/**
 * Copyright (c) 2022 Paul-Louis Ageneau
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#ifdef __linux__
#ifndef _GNU_SOURCE
#define _GNU_SOURCE // recvmmsg
#endif
#endif

#include "conn_mux.h"
#include "agent.h"
#include "base64.h"
#include "log.h"
#include "mux_proxy.h"
#include "socket.h"
#include "stun.h"
#include "thread.h"
#include "udp.h"

#include <assert.h>
#include <string.h>

#ifdef __linux__
#include <pthread.h>
#include <stdatomic.h>
#include <sys/eventfd.h>
#include <sys/uio.h>
#include <unistd.h>
#endif

#define BUFFER_SIZE 4096
#define INITIAL_MAP_SIZE 16
#define MAX_PENDING_PACKET_SIZE 2048
#define SEND_WAIT_MS 100                    // how long a refused datagram waits for room in the send buffer
#define SEND_QUEUE_BYTES (4 * 1024 * 1024) // refused datagrams the mux holds at once
#define SEND_CHECK_BYTES (512 * 1024)      // the share of it for STUN, data gets the rest
#define SEND_FLUSH_BATCH 64                // datagrams per sendmmsg
#define SEND_FLUSH_LIMIT 1024              // what the mux thread sends per pass, failed sends included
#define SEND_FLUSH_TIME_LIMIT_MS 2         // and how long it keeps at it
#define SEND_EXPIRE_LIMIT 2048             // expired datagrams it drops per pass
#define SEND_DRAIN_LIMIT 4                 // what a sender handles after queueing, expired ones included
#define RECV_BATCH_SIZE 64                 // datagrams per recvmmsg
#define RECV_LIMIT 1024                    // datagrams per pass, so timers and new agents still get a turn
#define DRAIN_ENTER_THRESHOLD 128          // datagrams in one pass before senders take turns
#define MAX_NOTIFICATIONS_PER_TICK 64
#define ICE_CHARACTERS "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
#define MAX_ADMISSION_CONTEXT 1024
#define MAX_ADMISSION_KEYS 8
#define MAX_ADMISSION_PREFIX 16
#define MAX_ADMISSION_SECRET 64
#define ADMISSION_DIGEST_SIZE 24

typedef struct admission_key {
	char prefix[MAX_ADMISSION_PREFIX + 1];
	size_t secret_size;
	uint8_t secret[MAX_ADMISSION_SECRET];
} admission_key_t;

typedef struct admission {
	size_t context_size;
	uint8_t context[MAX_ADMISSION_CONTEXT];
	int keys_count;
	admission_key_t keys[MAX_ADMISSION_KEYS];
} admission_t;

typedef struct pending_request {
	struct pending_request *next;
	struct pending_request *previous;
	struct pending_request *hash_next;
	struct pending_request *id_next;
	struct pending_request *expiry_next, *expiry_previous;
	struct pending_request *work_next, *work_previous;
	uint64_t id;
	timestamp_t deadline;
	addr_record_t src;
	// The PROXY protocol relay that brought it, which routes src once the request is attached
	addr_record_t relay;
	bool relayed;
	char local_ufrag[257];
	char remote_ufrag[257];
	char password[257];
	bool notified;
	bool verified;
	juice_agent_t *agent;
	size_t size;
	char data[MAX_PENDING_PACKET_SIZE];
} pending_request_t;

static mutex_t request_id_mutex = MUTEX_INITIALIZER;
static uint64_t next_request_id = 1;

typedef enum map_entry_type {
	MAP_ENTRY_TYPE_EMPTY = 0,
	MAP_ENTRY_TYPE_DELETED,
	MAP_ENTRY_TYPE_FULL
} map_entry_type_t;

typedef struct map_entry {
	map_entry_type_t type;
	juice_agent_t *agent;
	addr_record_t record;
} map_entry_t;

#ifdef __linux__
typedef struct queued_datagram {
	struct queued_datagram *next;
	addr_record_t to;
	timestamp_t deadline;
	int ds;
	size_t size;
	char data[];
} queued_datagram_t;

typedef struct send_queue {
	queued_datagram_t *head, *tail;
	size_t bytes;
} send_queue_t;

static queued_datagram_t *mux_unlink_head(send_queue_t *queue) {
	queued_datagram_t *datagram = queue->head;
	queue->head = datagram->next;
	if (!queue->head)
		queue->tail = NULL;
	queue->bytes -= sizeof(*datagram) + datagram->size;
	datagram->next = NULL;
	return datagram;
}

static void mux_pop_datagram(send_queue_t *queue) {
	free(mux_unlink_head(queue));
}

static void mux_free_list(queued_datagram_t *head) {
	while (head) {
		queued_datagram_t *next = head->next;
		free(head);
		head = next;
	}
}
#endif

typedef struct registry_impl {
	int conn_mux_registries_index;
	uint16_t port;
	char bind_address[ADDR_MAX_NUMERICHOST_LEN];
	thread_t thread;
	socket_t sock;
#ifdef __linux__
	// What every sender reads sits on its own cache lines, away from what the mux thread writes
	_Alignas(64) atomic_bool draining;
	_Atomic(timestamp_t) send_deadline; // earliest head deadline for poll, zero when empty
	// Set when the buffer refuses a datagram and cleared once poll reports room, so senders only
	// help drain the queues while the buffer can take more
	atomic_bool send_full;
	int wake_fd;

	// Senders route under the read lock, swaps and flow changes take the write lock
	_Alignas(64) _Atomic(mux_proxy_t *) atomic_proxy;
	pthread_rwlock_t proxy_rwlock;

	_Alignas(64) mutex_t send_mutex;
	// Under send_mutex
	send_queue_t checks, data;
	bool data_turn; // whether data goes next when both wait
	// Whether the mux thread is sending a batch it took off that queue, without send_mutex. Until
	// it is done nobody else sends from the queues, or past them.
	bool checks_inflight, data_inflight;

	_Atomic(uint64_t) send_refused;    // datagrams the buffer refused a sender
	_Atomic(uint64_t) send_queued;     // datagrams the queues took
	_Atomic(uint64_t) send_retried;    // queued datagrams sent later
	_Atomic(uint64_t) send_expired;    // queued datagrams dropped after SEND_WAIT_MS
	_Atomic(uint64_t) send_overflowed; // datagrams dropped as the queues were full
	timestamp_t send_report_at;        // mux thread only, like send_reported
	uint64_t send_reported;

	// Only the mux thread uses these
	char *rx_buf; // RECV_BATCH_SIZE buffers of BUFFER_SIZE
	struct mmsghdr rx_msgs[RECV_BATCH_SIZE];
	struct iovec rx_iovs[RECV_BATCH_SIZE];
	struct sockaddr_storage rx_addrs[RECV_BATCH_SIZE];

	_Alignas(64) map_entry_t *map;
#else
	mutex_t send_mutex;
	int send_ds;
	map_entry_t *map;
#endif
	int map_size;
	int map_count;
	int map_used; // full and deleted entries, as both make lookups probe further
	// Binary heap of the ready connections by next_timestamp, so waking up does not cost a visit to
	// every agent under the registry lock
	struct conn_impl **timers;
	int timers_size;
	int timers_count;
	juice_cb_mux_incoming_t cb_mux_incoming;
	juice_cb_mux_pending_t cb_mux_pending;
	void *mux_pending_user_ptr;
	bool pending_required;
	bool pending_closing;
	mutex_t callback_mutex;
	unsigned int max_pending;
	unsigned int pending_timeout_ms;
	unsigned int pending_count;
	unsigned int pending_bucket_count;
	pending_request_t **pending_buckets;
	pending_request_t **pending_ids;
	pending_request_t *pending_head;
	pending_request_t *pending_tail;
	pending_request_t *expiry_head, *expiry_tail;
	pending_request_t *notify_head, *notify_tail;
	pending_request_t *ready_head, *ready_tail;
	admission_t *admission;
	uint64_t received;
	uint64_t rejected;
	uint64_t notifications;
	uint64_t duplicates;
	void *mux_incoming_user_ptr;
	// Swapped under both the registry lock and the proxy lock (send_mutex off Linux), and senders
	// route through it under the latter
	mux_proxy_t *proxy;
} registry_impl_t;

typedef struct conn_impl {
	conn_registry_t *registry;
	juice_agent_t *agent;
	timestamp_t next_timestamp;
	int timer_index; // position in the heap of timers, or -1
	bool finished;
	int mapped; // source addresses mapped to the agent
	addr_record_t *mapped_addrs; // the same addresses, so removing them takes no scan of the map
	int mapped_addrs_size;
} conn_impl_t;

static conn_registry_t **conn_mux_registries;
static int conn_mux_registries_size;
static int conn_mux_registries_count;

conn_registry_t *conn_mux_get_registry(udp_socket_config_t *config) {
	for (int i = 0; i < conn_mux_registries_size; i++) {
		if (!conn_mux_registries[i]) {
			continue;
		}

		conn_registry_t *registry = conn_mux_registries[i];
		registry_impl_t *impl = registry->impl;

		if (strcmp(impl->bind_address, config->bind_address ? config->bind_address : "") == 0 &&
            impl->port >= config->port_begin && (config->port_end == 0 || impl->port <= config->port_end)) {
			return registry;
		}
	}

	return NULL;
}

static int conn_mux_add_registry(conn_registry_t *registry) {
	int i = 0;
		while (i < conn_mux_registries_size && conn_mux_registries[i])
			++i;

	if (i == conn_mux_registries_size) {
		int new_size = conn_mux_registries_size * 2;

		if (new_size == 0) {
			new_size = 1;
		}

		JLOG_DEBUG("Reallocating registries array, new_size=%d", new_size);
		assert(new_size > 0);

		conn_registry_t **new_registries =
				realloc(conn_mux_registries, new_size * sizeof(conn_registry_t *));
		if (!new_registries) {
			JLOG_FATAL("Memory reallocation failed for registries array");
			return -1;
		}

		conn_mux_registries = new_registries;
		conn_mux_registries_size = new_size;
		memset(conn_mux_registries + i, 0, (new_size - i) * sizeof(conn_registry_t *));
	}

	conn_mux_registries[i] = registry;
	++conn_mux_registries_count;

	registry_impl_t *impl = registry->impl;
	impl->conn_mux_registries_index = i;

	return 0;
}

static bool is_ready(const juice_agent_t *agent) {
	if (!agent)
		return false;

	conn_impl_t *conn_impl = agent->conn_impl;
	if (!conn_impl || conn_impl->finished)
		return false;

	return true;
}

static void timer_place(registry_impl_t *impl, conn_impl_t *conn_impl, int i) {
	impl->timers[i] = conn_impl;
	conn_impl->timer_index = i;
}

// Moves the connection at position i to where its next_timestamp belongs
static void timer_sift(registry_impl_t *impl, int i) {
	conn_impl_t *conn_impl = impl->timers[i];
	while (i > 0) {
		int parent = (i - 1) / 2;
		if (impl->timers[parent]->next_timestamp <= conn_impl->next_timestamp)
			break;
		timer_place(impl, impl->timers[parent], i);
		i = parent;
	}
	while (true) {
		int child = 2 * i + 1;
		if (child >= impl->timers_count)
			break;
		if (child + 1 < impl->timers_count &&
		    impl->timers[child + 1]->next_timestamp < impl->timers[child]->next_timestamp)
			++child;
		if (conn_impl->next_timestamp <= impl->timers[child]->next_timestamp)
			break;
		timer_place(impl, impl->timers[child], i);
		i = child;
	}
	timer_place(impl, conn_impl, i);
}

// There is always room, as conn_mux_init() makes some for every agent
static void timer_add(registry_impl_t *impl, conn_impl_t *conn_impl) {
	assert(conn_impl->timer_index < 0 && impl->timers_count < impl->timers_size);
	int i = impl->timers_count++;
	timer_place(impl, conn_impl, i);
	timer_sift(impl, i);
}

static void timer_remove(registry_impl_t *impl, conn_impl_t *conn_impl) {
	int i = conn_impl->timer_index;
	if (i < 0)
		return;

	conn_impl->timer_index = -1;
	conn_impl_t *last = impl->timers[--impl->timers_count];
	if (last != conn_impl) {
		timer_place(impl, last, i);
		timer_sift(impl, i);
	}
}

static void set_next_timestamp(conn_impl_t *conn_impl, timestamp_t timestamp) {
	conn_impl->next_timestamp = timestamp;
	// It has no timer while it updates, and the update adds it back after
	if (conn_impl->timer_index >= 0)
		timer_sift(conn_impl->registry->impl, conn_impl->timer_index);
}

static void finish(conn_impl_t *conn_impl) {
	conn_impl->finished = true;
	timer_remove(conn_impl->registry->impl, conn_impl);
}

static map_entry_t *find_map_entry(registry_impl_t *impl, const addr_record_t *record,
                                   bool allow_deleted);
static int insert_map_entry(registry_impl_t *impl, const addr_record_t *record,
                            juice_agent_t *agent);
static int remove_map_entries(registry_impl_t *impl, juice_agent_t *agent);
static int rebuild_map(registry_impl_t *impl, int new_size);

static map_entry_t *find_map_entry(registry_impl_t *impl, const addr_record_t *record,
                                   bool allow_deleted) {
	// Hash the port too, as a relay or a NAT brings many clients from the same address
	unsigned long key = addr_record_hash(record, true) % impl->map_size;
	unsigned long pos = key;
	while (true) {
		map_entry_t *entry = impl->map + pos;
		if (entry->type == MAP_ENTRY_TYPE_EMPTY ||
		    addr_record_is_equal(&entry->record, record, true)) // compare ports
			break;

		if (entry->type == MAP_ENTRY_TYPE_DELETED && allow_deleted)
			break;

		pos = (pos + 1) % impl->map_size;
		if (pos == key)
			return NULL;
	}
	return impl->map + pos;
}

static int insert_map_entry(registry_impl_t *impl, const addr_record_t *record,
                            juice_agent_t *agent) {

	map_entry_t *entry = find_map_entry(impl, record, false);
	if (!entry || entry->type != MAP_ENTRY_TYPE_FULL) {
		// Deleted entries never turn back into empty ones by themselves - without any empty ones left,
		// looking up an unknown address would probe the whole map
		bool full = impl->map_count * 2 >= impl->map_size;
		if (full || impl->map_used * 4 >= impl->map_size * 3) {
			if (rebuild_map(impl, full ? impl->map_size * 2 : impl->map_size) != 0)
				return -1;
		}
		entry = find_map_entry(impl, record, true); // allow deleted
		if (!entry)
			return -1;
	}

	if (entry->type != MAP_ENTRY_TYPE_FULL)
		++impl->map_count;
	if (entry->type == MAP_ENTRY_TYPE_EMPTY)
		++impl->map_used;

	entry->type = MAP_ENTRY_TYPE_FULL;
	entry->agent = agent;
	entry->record = *record;

	JLOG_VERBOSE("Added map entry, count=%d", impl->map_count);
	return 0;
}

static int remove_map_entries(registry_impl_t *impl, juice_agent_t *agent) {
	conn_impl_t *conn_impl = agent->conn_impl;
	int count = 0;
	for (int i = 0; i < conn_impl->mapped; ++i) {
		// Another agent may have taken the address since, or an earlier one removed it
		map_entry_t *entry = find_map_entry(impl, conn_impl->mapped_addrs + i, false);
		if (entry && entry->type == MAP_ENTRY_TYPE_FULL && entry->agent == agent) {
			entry->type = MAP_ENTRY_TYPE_DELETED;
			entry->agent = NULL;
			++count;
		}
	}

	assert(impl->map_count >= count);
	impl->map_count -= count;

	JLOG_VERBOSE("Removed %d map entries, count=%d", count, impl->map_count);
	return 0;
}

// Also drops the deleted entries
static int rebuild_map(registry_impl_t *impl, int new_size) {
	JLOG_DEBUG("Rebuilding map, new_size=%d", new_size);

	map_entry_t *new_map = calloc(1, new_size * sizeof(map_entry_t));
	if (!new_map) {
		JLOG_FATAL("Memory allocation failed for map");
		return -1;
	}

	map_entry_t *old_map = impl->map;
	int old_size = impl->map_size;
	impl->map = new_map;
	impl->map_size = new_size;
	impl->map_count = 0;
	impl->map_used = 0;

	for (int i = 0; i < old_size; ++i) {
		map_entry_t *old_entry = old_map + i;
		if (old_entry->type == MAP_ENTRY_TYPE_FULL)
			insert_map_entry(impl, &old_entry->record, old_entry->agent);
	}

	free(old_map);
	return 0;
}

int conn_mux_prepare(conn_registry_t *registry, struct pollfd *pfd, timestamp_t *next_timestamp);
int conn_mux_process(conn_registry_t *registry, struct pollfd *pfd);
int conn_mux_recv(conn_registry_t *registry, char *buffer, size_t size, addr_record_t *src);
void conn_mux_fail(conn_registry_t *registry);
int conn_mux_run(conn_registry_t *registry);
#ifdef __linux__
static void mux_flush_queue(registry_impl_t *impl, bool writable);
static void mux_report_queue(registry_impl_t *impl);
#endif

static thread_return_t THREAD_CALL conn_mux_thread_entry(void *arg) {
	thread_set_name_self("juice mux");
	conn_registry_t *registry = (conn_registry_t *)arg;
	conn_mux_run(registry);
	return (thread_return_t)0;
}

int conn_mux_registry_init(conn_registry_t *registry, udp_socket_config_t *config) {
    if (config->bind_address && strlen(config->bind_address) >= ADDR_MAX_NUMERICHOST_LEN) return -1;
#ifdef __linux__
	// Aligned for the cache lines its fields are laid out on
	registry_impl_t *registry_impl = aligned_alloc(64, sizeof(registry_impl_t));
	if (registry_impl)
		memset(registry_impl, 0, sizeof(registry_impl_t));
#else
	registry_impl_t *registry_impl = calloc(1, sizeof(registry_impl_t));
#endif
	if (!registry_impl) {
		JLOG_FATAL("Memory allocation failed for connections registry impl");
		return -1;
	}

    if (config->bind_address) strcpy(registry_impl->bind_address, config->bind_address);
	registry_impl->map = calloc(INITIAL_MAP_SIZE, sizeof(map_entry_t));
	if (!registry_impl->map) {
		JLOG_FATAL("Memory allocation failed for map");
		free(registry_impl);
		return -1;
	}
	registry_impl->map_size = INITIAL_MAP_SIZE;
	registry_impl->map_count = 0;

	registry_impl->sock = udp_create_socket(config);
	if (registry_impl->sock == INVALID_SOCKET) {
		JLOG_FATAL("UDP socket creation failed");
		free(registry_impl->map);
		free(registry_impl);
		return -1;
	}

	registry_impl->port = udp_get_port(registry_impl->sock);

#ifdef __linux__
	registry_impl->rx_buf = malloc((size_t)RECV_BATCH_SIZE * BUFFER_SIZE);
	if (!registry_impl->rx_buf) {
		JLOG_FATAL("Memory allocation failed for the receive buffers");
		closesocket(registry_impl->sock);
		free(registry_impl->map);
		free(registry_impl);
		return -1;
	}
	atomic_init(&registry_impl->draining, false);
	atomic_init(&registry_impl->send_deadline, 0);
	atomic_init(&registry_impl->send_full, false);
	atomic_init(&registry_impl->atomic_proxy, NULL);
	atomic_init(&registry_impl->send_refused, 0);
	atomic_init(&registry_impl->send_queued, 0);
	atomic_init(&registry_impl->send_retried, 0);
	atomic_init(&registry_impl->send_expired, 0);
	atomic_init(&registry_impl->send_overflowed, 0);
	pthread_rwlock_init(&registry_impl->proxy_rwlock, NULL);
	registry_impl->wake_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	if (registry_impl->wake_fd < 0)
		JLOG_WARN("Could not create the send queue's eventfd, errno=%d", errno);

	// This one socket carries checks, acknowledgments and data for every peer, so it gets more
	// burst capacity both ways. The kernel caps it at rmem_max and wmem_max.
	const int buffer_bytes = 8 * 1024 * 1024;
	if (setsockopt(registry_impl->sock, SOL_SOCKET, SO_RCVBUF, &buffer_bytes,
	               sizeof(buffer_bytes)) < 0)
		JLOG_WARN("Could not enlarge mux receive buffer, errno=%d", sockerrno);
	if (setsockopt(registry_impl->sock, SOL_SOCKET, SO_SNDBUF, &buffer_bytes,
	               sizeof(buffer_bytes)) < 0)
		JLOG_WARN("Could not enlarge mux send buffer, errno=%d", sockerrno);

	// Linux doubles what it grants for its own bookkeeping, and reports the doubled size
	int receive_bytes = 0, send_bytes = 0;
	socklen_t optlen = sizeof(int);
	if (getsockopt(registry_impl->sock, SOL_SOCKET, SO_RCVBUF, &receive_bytes, &optlen) == 0 &&
	    receive_bytes / 2 < buffer_bytes)
		JLOG_WARN("Mux receive buffer capped by rmem_max at %d bytes", receive_bytes / 2);
	optlen = sizeof(int);
	if (getsockopt(registry_impl->sock, SOL_SOCKET, SO_SNDBUF, &send_bytes, &optlen) == 0 &&
	    send_bytes / 2 < buffer_bytes)
		JLOG_WARN("Mux send buffer capped by wmem_max at %d bytes", send_bytes / 2);
#endif

	mutex_init(&registry_impl->send_mutex, 0);
	mutex_init(&registry_impl->callback_mutex, 0);
	registry->impl = registry_impl;

	if (conn_mux_add_registry(registry)) {
		JLOG_FATAL("Could not add registry");
		goto error;
	}
	JLOG_DEBUG("Starting connections thread");
	int ret = thread_init(&registry_impl->thread, conn_mux_thread_entry, registry);
	if (ret) {
		JLOG_FATAL("Thread creation failed, error=%d", ret);
		conn_mux_registries[registry_impl->conn_mux_registries_index] = NULL;
		--conn_mux_registries_count;
		goto error;
	}

	return 0;

error:
	mutex_destroy(&registry_impl->callback_mutex);
	mutex_destroy(&registry_impl->send_mutex);
#ifdef __linux__
	pthread_rwlock_destroy(&registry_impl->proxy_rwlock);
	free(registry_impl->rx_buf);
	if (registry_impl->wake_fd >= 0)
		close(registry_impl->wake_fd);
#endif
	closesocket(registry_impl->sock);
	free(registry_impl->map);
	free(registry_impl);
	registry->impl = NULL;
	return -1;
}

static unsigned long pending_hash(const addr_record_t *src, const char *local,
                                  const char *remote) {
	unsigned long hash = addr_record_hash(src, true);
	for (const unsigned char *p = (const unsigned char *)local; *p; ++p)
		hash = hash * 33 + *p;
	hash = hash * 33 + ':';
	for (const unsigned char *p = (const unsigned char *)remote; *p; ++p)
		hash = hash * 33 + *p;
	return hash;
}

static void remove_expiry(registry_impl_t *impl, pending_request_t *request) {
	if (request->expiry_previous) request->expiry_previous->expiry_next = request->expiry_next;
	else impl->expiry_head = request->expiry_next;
	if (request->expiry_next) request->expiry_next->expiry_previous = request->expiry_previous;
	else impl->expiry_tail = request->expiry_previous;
	request->expiry_next = request->expiry_previous = NULL;
}

static void remove_work(pending_request_t **head, pending_request_t **tail,
                        pending_request_t *request) {
	if (request->work_previous) request->work_previous->work_next = request->work_next;
	else *head = request->work_next;
	if (request->work_next) request->work_next->work_previous = request->work_previous;
	else *tail = request->work_previous;
	request->work_next = request->work_previous = NULL;
}

static void append_work(pending_request_t **head, pending_request_t **tail,
                        pending_request_t *request) {
	request->work_previous = *tail;
	if (*tail) (*tail)->work_next = request;
	else *head = request;
	*tail = request;
}

static void remove_pending(registry_impl_t *impl, pending_request_t *request) {
	unsigned long bucket = pending_hash(&request->src, request->local_ufrag,
	                                   request->remote_ufrag) % impl->pending_bucket_count;
	pending_request_t **link = &impl->pending_buckets[bucket];
	while (*link != request) link = &(*link)->hash_next;
	*link = request->hash_next;
	link = &impl->pending_ids[request->id % impl->pending_bucket_count];
	while (*link != request) link = &(*link)->id_next;
	*link = request->id_next;
	if (request->agent) remove_work(&impl->ready_head, &impl->ready_tail, request);
	else {
		remove_expiry(impl, request);
		if (!request->notified) remove_work(&impl->notify_head, &impl->notify_tail, request);
	}
	if (request->previous) request->previous->next = request->next;
	else impl->pending_head = request->next;
	if (request->next) request->next->previous = request->previous;
	else impl->pending_tail = request->previous;
	--impl->pending_count;
	memset(request->password, 0, sizeof(request->password));
	memset(request->data, 0, request->size);
	free(request);
}

static void clear_pending(registry_impl_t *impl) {
	while (impl->pending_head) remove_pending(impl, impl->pending_head);
}

static void expire_pending(registry_impl_t *impl, timestamp_t now) {
	// All unaccepted requests use the same timeout and duplicates never extend it.
	while (impl->expiry_head && impl->expiry_head->deadline <= now) {
		++impl->rejected;
		remove_pending(impl, impl->expiry_head);
	}
}

static pending_request_t *pending_by_id(registry_impl_t *impl, uint64_t id) {
	if (!impl->pending_ids) return NULL;
	for (pending_request_t *request = impl->pending_ids[id % impl->pending_bucket_count];
	     request; request = request->id_next)
		if (request->id == id) return request;
	return NULL;
}

static void wipe(void *data, size_t size) {
	volatile uint8_t *bytes = data;
	while (size--) *bytes++ = 0;
}

static void destroy_admission(registry_impl_t *impl) {
	if (!impl->admission) return;
	wipe(impl->admission, sizeof(*impl->admission));
	free(impl->admission);
	impl->admission = NULL;
}

static bool admission_verifies(conn_registry_t *registry, char *data, size_t size,
                               const stun_message_t *msg, const char *local) {
	const admission_t *admission = ((registry_impl_t *)registry->impl)->admission;
	if (!admission) return true;
	for (int i = 0; i < registry->agents_size; ++i) {
		juice_agent_t *agent = registry->agents[i];
		if (is_ready(agent) && *agent->local.ice_pwd != '\0' &&
		    strcmp(local, agent->local.ice_ufrag) == 0 &&
		    stun_check_integrity(data, size, msg, agent->local.ice_pwd))
			return true;
	}
	size_t local_size = strlen(local);
	for (int i = 0; i < admission->keys_count; ++i) {
		const admission_key_t *key = &admission->keys[i];
		if (strncmp(local, key->prefix, strlen(key->prefix)) != 0) continue;
		uint8_t input[MAX_ADMISSION_CONTEXT + 256];
		memcpy(input, admission->context, admission->context_size);
		memcpy(input + admission->context_size, local, local_size);
		uint8_t digest[HMAC_SHA256_SIZE];
		hmac_sha256(input, admission->context_size + local_size, key->secret, key->secret_size,
		            digest);
		char password[ADMISSION_DIGEST_SIZE / 3 * 4 + 1];
		bool verified = BASE64_ENCODE(digest, ADMISSION_DIGEST_SIZE, password, sizeof(password)) > 0 &&
		                stun_check_integrity(data, size, msg, password);
		wipe(digest, sizeof(digest));
		wipe(password, sizeof(password));
		if (verified) return true;
	}
	return false;
}

static void defer_request(conn_registry_t *registry, const addr_record_t *src,
                          const addr_record_t *relay, const char *local, const char *remote,
                          char *data, size_t size, const stun_message_t *msg) {
	registry_impl_t *impl = registry->impl;
	if (!impl->cb_mux_pending || size > MAX_PENDING_PACKET_SIZE) {
		++impl->rejected;
		return;
	}
	unsigned long bucket = pending_hash(src, local, remote) % impl->pending_bucket_count;
	for (pending_request_t *request = impl->pending_buckets[bucket]; request;
	     request = request->hash_next) {
		if (addr_record_is_equal(src, &request->src, true) &&
		    strcmp(local, request->local_ufrag) == 0 &&
		    strcmp(remote, request->remote_ufrag) == 0) {
			++impl->duplicates;
			return; // Duplicates neither replace the first packet nor extend its deadline.
		}
	}
	// A relay that could not route src on attach is refused now, before anyone is notified
	if (impl->pending_count >= impl->max_pending ||
	    (relay && !mux_proxy_admits(impl->proxy, relay, src)) ||
	    !admission_verifies(registry, data, size, msg, local)) {
		++impl->rejected;
		return;
	}
	pending_request_t *request = calloc(1, sizeof(*request));
	if (!request) { ++impl->rejected; return; }
	mutex_lock(&request_id_mutex);
	request->id = next_request_id;
	if (next_request_id != 0) ++next_request_id;
	mutex_unlock(&request_id_mutex);
	if (!request->id) { free(request); ++impl->rejected; return; }
	request->src = *src;
	if (relay) {
		request->relay = *relay;
		request->relayed = true;
	}
	request->deadline = current_timestamp() + impl->pending_timeout_ms;
	strcpy(request->local_ufrag, local);
	strcpy(request->remote_ufrag, remote);
	request->size = size;
	memcpy(request->data, data, size);
	request->hash_next = impl->pending_buckets[bucket];
	impl->pending_buckets[bucket] = request;
	request->previous = impl->pending_tail;
	if (impl->pending_tail) impl->pending_tail->next = request;
	else impl->pending_head = request;
	impl->pending_tail = request;
	request->id_next = impl->pending_ids[request->id % impl->pending_bucket_count];
	impl->pending_ids[request->id % impl->pending_bucket_count] = request;
	request->expiry_previous = impl->expiry_tail;
	if (impl->expiry_tail) impl->expiry_tail->expiry_next = request;
	else impl->expiry_head = request;
	impl->expiry_tail = request;
	append_work(&impl->notify_head, &impl->notify_tail, request);
	++impl->pending_count;
}

// Callback serialization is separate from the registry lock. Stop first detaches
// the callback, then waits here without holding the global registry-entry lock.
static void dispatch_pending(conn_registry_t *registry) {
	registry_impl_t *impl = registry->impl;
	for (unsigned int i = 0; i < MAX_NOTIFICATIONS_PER_TICK; ++i) {
		mutex_lock(&impl->callback_mutex);
		mutex_lock(&registry->mutex);
		expire_pending(impl, current_timestamp());
		pending_request_t *request = impl->notify_head;
		juice_cb_mux_pending_t cb = impl->cb_mux_pending;
		if (!cb || !request) {
			mutex_unlock(&registry->mutex);
			mutex_unlock(&impl->callback_mutex);
			break;
		}
		char local[257], remote[257], host[ADDR_MAX_NUMERICHOST_LEN];
		if (getnameinfo((const struct sockaddr *)&request->src.addr, request->src.len,
		                host, sizeof(host), NULL, 0, NI_NUMERICHOST) != 0) {
			++impl->rejected;
			remove_pending(impl, request);
			mutex_unlock(&registry->mutex);
			mutex_unlock(&impl->callback_mutex);
			continue;
		}
		strcpy(local, request->local_ufrag);
		strcpy(remote, request->remote_ufrag);
		juice_mux_pending_request_t info = {request->id,
			{local, remote, host, addr_get_port((const struct sockaddr *)&request->src.addr)}};
		void *user_ptr = impl->mux_pending_user_ptr;
		remove_work(&impl->notify_head, &impl->notify_tail, request);
		request->notified = true;
		++impl->notifications;
		mutex_unlock(&registry->mutex);
		cb(&info, user_ptr);
		mutex_unlock(&impl->callback_mutex);
	}
}

void conn_mux_registry_cleanup(conn_registry_t *registry) {
	registry_impl_t *registry_impl = registry->impl;

	JLOG_VERBOSE("Waiting for connections thread");
	thread_join(registry_impl->thread, NULL);
	clear_pending(registry_impl);
	destroy_admission(registry_impl);
	free(registry_impl->pending_buckets);
	free(registry_impl->pending_ids);
	mux_proxy_destroy(registry_impl->proxy);

	if (registry_impl->conn_mux_registries_index > -1) {
		int i = registry_impl->conn_mux_registries_index;
		assert(conn_mux_registries[i] == registry);
		conn_mux_registries[i] = NULL;
		registry_impl->conn_mux_registries_index = -1;
	}

	assert(conn_mux_registries_count > 0);
	--conn_mux_registries_count;
	if (conn_mux_registries_count == 0) {
		free(conn_mux_registries);
		conn_mux_registries = NULL;
		conn_mux_registries_size = 0;
	}

	mutex_destroy(&registry_impl->callback_mutex);
	mutex_destroy(&registry_impl->send_mutex);
#ifdef __linux__
	pthread_rwlock_destroy(&registry_impl->proxy_rwlock);
	while (registry_impl->checks.head)
		mux_pop_datagram(&registry_impl->checks);
	while (registry_impl->data.head)
		mux_pop_datagram(&registry_impl->data);
	free(registry_impl->rx_buf);
	if (registry_impl->wake_fd >= 0)
		close(registry_impl->wake_fd);
#endif
	closesocket(registry_impl->sock);
	free(registry_impl->map);
	free(registry_impl->timers);
	free(registry->impl);
	registry->impl = NULL;
}

int conn_mux_prepare(conn_registry_t *registry, struct pollfd *pfd, timestamp_t *next_timestamp) {
	timestamp_t now = current_timestamp();
	*next_timestamp = now + 60000;

	mutex_lock(&registry->mutex);
	registry_impl_t *registry_impl = registry->impl;
	pfd->fd = registry_impl->sock;
	pfd->events = POLLIN;
#ifdef __linux__
	pfd[1].fd = registry_impl->wake_fd;
	pfd[1].events = POLLIN;
	timestamp_t deadline = atomic_load_explicit(&registry_impl->send_deadline, memory_order_acquire);
	if (deadline) {
		pfd->events |= POLLOUT;
		if (*next_timestamp > deadline)
			*next_timestamp = deadline;
	}
#endif

	if (registry_impl->timers_count > 0 &&
	    *next_timestamp > registry_impl->timers[0]->next_timestamp)
		*next_timestamp = registry_impl->timers[0]->next_timestamp;

	int count = registry->agents_count;
	registry_impl_t *impl = registry->impl;
	// Whatever keeps the registry also keeps its thread, as agents may join later
	if (impl->cb_mux_incoming || impl->cb_mux_pending || impl->pending_closing || impl->proxy)
		++count;
	if (impl->notify_head || impl->ready_head) *next_timestamp = now;
	else if (impl->expiry_head && *next_timestamp > impl->expiry_head->deadline)
		*next_timestamp = impl->expiry_head->deadline;
	mutex_unlock(&registry->mutex);
	return count;
}

// Whether the datagram is a binding request signed with the agent's credentials
static bool authenticates(juice_agent_t *agent, char *buf, size_t len) {
	stun_message_t msg;
	return is_stun_datagram(buf, len) && stun_read(buf, len, &msg) >= 0 &&
	       msg.msg_class == STUN_CLASS_REQUEST && msg.has_integrity &&
	       agent_verify_stun_binding(agent, buf, len, &msg) == 0;
}

// Makes room to remember one more mapped address before the map takes it
static int reserve_mapped_addr(conn_impl_t *conn_impl) {
	if (conn_impl->mapped < conn_impl->mapped_addrs_size)
		return 0;
	int size = conn_impl->mapped_addrs_size ? conn_impl->mapped_addrs_size * 2 : 2;
	addr_record_t *addrs = realloc(conn_impl->mapped_addrs, size * sizeof(addr_record_t));
	if (!addrs) {
		JLOG_ERROR("Memory allocation failed for mapped addresses");
		return -1;
	}
	conn_impl->mapped_addrs = addrs;
	conn_impl->mapped_addrs_size = size;
	return 0;
}

// Maps src to the agent a datagram from it authenticated for, routed through the relay that
// brought the datagram if any
static bool map_source(conn_registry_t *registry, const addr_record_t *src,
                       const addr_record_t *relay, juice_agent_t *agent, timestamp_t now) {
	registry_impl_t *impl = registry->impl;
	conn_impl_t *conn_impl = agent->conn_impl;
	// An agent checks no more remote addresses than this, so further ones would serve nothing
	if (conn_impl->mapped >= ICE_MAX_CANDIDATES_COUNT || reserve_mapped_addr(conn_impl) != 0 ||
	    (relay && impl->proxy && mux_proxy_commit(impl->proxy, relay, src, now) != 0) ||
	    insert_map_entry(impl, src, agent) != 0) {
		++impl->rejected;
		return false;
	}
	conn_impl->mapped_addrs[conn_impl->mapped++] = *src;
	return true;
}

// relay is the PROXY protocol relay that brought the datagram, when it does not route src yet
static juice_agent_t *lookup_agent(conn_registry_t *registry, char *buf, size_t len,
                                   const addr_record_t *src, const addr_record_t *relay,
                                   timestamp_t now) {
	JLOG_VERBOSE("Looking up agent from address");

	registry_impl_t *registry_impl = registry->impl;
	map_entry_t *entry = find_map_entry(registry_impl, src, false);
	juice_agent_t *agent = entry && entry->type == MAP_ENTRY_TYPE_FULL ? entry->agent : NULL;
	if (agent) {
		JLOG_DEBUG("Found agent from address");
		// A relay new to the client routes it only once the client's own credentials sign a
		// datagram it brought, such as a consent check. The datagram is passed on either way.
		if (relay && is_ready(agent) && authenticates(agent, buf, len))
			mux_proxy_commit(registry_impl->proxy, relay, src, now);
		return agent;
	}

	if (!is_stun_datagram(buf, len)) {
		++registry_impl->rejected;
		JLOG_DEBUG("Got non-STUN message from unknown source address");
		return NULL;
	}

	JLOG_VERBOSE("Looking up agent from STUN message content");

	stun_message_t msg;
	if (stun_read(buf, len, &msg) < 0) {
		++registry_impl->rejected;
		JLOG_DEBUG("STUN message reading failed");
		return NULL;
	}

	if (msg.msg_class == STUN_CLASS_REQUEST && msg.msg_method == STUN_METHOD_BINDING &&
	    msg.has_integrity) {
		// Binding request from peer
		char username[STUN_MAX_USERNAME_LEN];
		strcpy(username, msg.credentials.username);
		char *separator = strchr(username, ':');
		if (!separator) {
			++registry_impl->rejected;
			JLOG_DEBUG("Invalid STUN username");
			return NULL;
		}
		*separator = '\0';
		const char *local_ufrag = username;
		const char *remote_ufrag = separator + 1;
		if (strlen(local_ufrag) < 4 || strlen(local_ufrag) > 256 ||
		    strlen(remote_ufrag) < 4 || strlen(remote_ufrag) > 256 ||
		    strspn(local_ufrag, ICE_CHARACTERS) != strlen(local_ufrag) ||
		    strspn(remote_ufrag, ICE_CHARACTERS) != strlen(remote_ufrag)) {
			++registry_impl->rejected;
			return NULL;
		}
		bool ufrag_matched = false;
		for (int i = 0; i < registry->agents_size; ++i) {
			agent = registry->agents[i];
			// Behind a pending listener only direct agents skip admission.
			if (is_ready(agent) && (!registry_impl->pending_required || agent->config.mux_direct) &&
			    strcmp(local_ufrag, agent->local.ice_ufrag) == 0) {
				JLOG_DEBUG("Found agent from ICE ufrag");
				ufrag_matched = true;
				// A username match alone must never authorize the source address. Generated ufrags
				// are short, so another agent may share this one: only the password tells them apart.
				if (agent_verify_stun_binding(agent, buf, len, &msg) != 0)
					continue;
				return map_source(registry, src, relay, agent, now) ? agent : NULL;
			}
		}
		// Past a direct agent sharing the ufrag too, as a client of the listener may share it
		if (registry_impl->pending_required) {
			defer_request(registry, src, relay, local_ufrag, remote_ufrag, buf, len, &msg);
			return NULL;
		}
		if (ufrag_matched) {
			++registry_impl->rejected;
			return NULL;
		}

		registry_impl_t *impl = registry->impl;

		if (impl->cb_mux_incoming) {
			JLOG_DEBUG("Found STUN request with unknown ICE ufrag");
			char host[ADDR_MAX_NUMERICHOST_LEN];
			if (getnameinfo((const struct sockaddr *)&src->addr, src->len, host, ADDR_MAX_NUMERICHOST_LEN, NULL, 0, NI_NUMERICHOST)) {
				JLOG_ERROR("getnameinfo failed, errno=%d", sockerrno);
				return NULL;
			}

			juice_mux_binding_request_t incoming_info;

			incoming_info.local_ufrag = local_ufrag;
			incoming_info.remote_ufrag = separator + 1;
			incoming_info.address = host;
			incoming_info.port = addr_get_port((struct sockaddr *)src);

			impl->cb_mux_incoming(&incoming_info, impl->mux_incoming_user_ptr);

			return NULL;
		}
	} else {
		if (!STUN_IS_RESPONSE(msg.msg_class)) {
			++registry_impl->rejected;
			JLOG_DEBUG("Got unexpected STUN message from unknown source address");
			return NULL;
		}

		for (int i = 0; i < registry->agents_size; ++i) {
			agent = registry->agents[i];
			if (is_ready(agent)) {
				if (agent_find_entry_from_transaction_id(agent, msg.transaction_id)) {
					JLOG_DEBUG("Found agent from transaction ID");
					return agent;
				}
			}
		}
	}

	return NULL;
}

static void process_datagram(conn_registry_t *registry, char *data, size_t size,
                             const addr_record_t *src, const addr_record_t *relay,
                             timestamp_t now) {
    juice_agent_t *agent = lookup_agent(registry, data, size, src, relay, now);
    if (!agent || !is_ready(agent)) {
        JLOG_DEBUG("Agent not found for incoming datagram, dropping");
        return;
    }
    conn_impl_t *conn_impl = agent->conn_impl;
    if (agent_conn_recv(agent, data, size, src) != 0) {
        JLOG_WARN("Agent receive failed");
        finish(conn_impl);
        return;
    }
    set_next_timestamp(conn_impl, current_timestamp());
}

static void receive_datagram(conn_registry_t *registry, char *data, size_t size,
                             addr_record_t *src, timestamp_t now) {
	registry_impl_t *impl = registry->impl;
	if (JLOG_DEBUG_ENABLED) {
		char src_str[ADDR_MAX_STRING_LEN];
		addr_record_to_string(src, src_str, ADDR_MAX_STRING_LEN);
		JLOG_DEBUG("Demultiplexing incoming datagram from %s", src_str);
	}

	++impl->received;
	addr_record_t relay;
	int relayed = impl->proxy ? mux_proxy_receive(impl->proxy, &data, &size, src, &relay, now) : 0;
	if (relayed < 0) {
		++impl->rejected;
		return;
	}
	process_datagram(registry, data, size, src, relayed ? &relay : NULL, now);
}

#ifdef __linux__
// Reads up to RECV_LIMIT datagrams, RECV_BATCH_SIZE per call. From DRAIN_ENTER_THRESHOLD on,
// senders take turns behind send_mutex so checks and acknowledgments get through, until a pass
// empties the socket. Returns -1 if receiving failed.
static int receive_batches(conn_registry_t *registry, timestamp_t now) {
	registry_impl_t *impl = registry->impl;
	int taken = 0;    // including empty datagrams, so the limit holds
	int received = 0; // only those with data
	int ignored = 0;
	bool empty = false;
	while (taken < RECV_LIMIT) {
		int count = RECV_LIMIT - taken < RECV_BATCH_SIZE ? RECV_LIMIT - taken : RECV_BATCH_SIZE;
		for (int i = 0; i < count; ++i) {
			impl->rx_iovs[i].iov_base = impl->rx_buf + (size_t)i * BUFFER_SIZE;
			impl->rx_iovs[i].iov_len = BUFFER_SIZE;
			struct msghdr *hdr = &impl->rx_msgs[i].msg_hdr;
			memset(hdr, 0, sizeof(*hdr));
			hdr->msg_name = impl->rx_addrs + i;
			hdr->msg_namelen = sizeof(impl->rx_addrs[i]);
			hdr->msg_iov = impl->rx_iovs + i;
			hdr->msg_iovlen = 1;
		}

		int n = recvmmsg(impl->sock, impl->rx_msgs, (unsigned int)count, MSG_DONTWAIT, NULL);
		if (n < 0) {
			int err = sockerrno;
			if (err == SEINTR)
				continue;
			if (err == SEAGAIN || err == SEWOULDBLOCK) {
				empty = true;
				break;
			}
			// ICMP errors, which udp_recvfrom ignores too
			if (err == SECONNRESET || err == SENETRESET || err == SECONNREFUSED) {
				if (++ignored < RECV_BATCH_SIZE)
					continue;
				break;
			}
			JLOG_ERROR("recvmmsg failed, errno=%d", err);
			return -1;
		}

		taken += n;
		for (int i = 0; i < n; ++i) {
			if (impl->rx_msgs[i].msg_len == 0)
				continue; // empty datagram (used to interrupt)

			if (++received == DRAIN_ENTER_THRESHOLD)
				atomic_store_explicit(&impl->draining, true, memory_order_relaxed);

			addr_record_t src;
			src.socktype = SOCK_DGRAM;
			src.len = impl->rx_msgs[i].msg_hdr.msg_namelen;
			memcpy(&src.addr, impl->rx_addrs + i, src.len);
			addr_unmap_inet6_v4mapped((struct sockaddr *)&src.addr, &src.len);
			receive_datagram(registry, impl->rx_buf + (size_t)i * BUFFER_SIZE,
			                 impl->rx_msgs[i].msg_len, &src, now);
		}
		if (n < count) {
			empty = true;
			break;
		}
	}

	// A pass that ended right at the limit may have emptied the socket as well
	if (!empty) {
		char byte;
		empty = recv(impl->sock, &byte, 1, MSG_PEEK | MSG_DONTWAIT) < 0 &&
		        (sockerrno == SEAGAIN || sockerrno == SEWOULDBLOCK);
	}
	if (empty)
		atomic_store_explicit(&impl->draining, false, memory_order_relaxed);
	return 0;
}
#endif

int conn_mux_process(conn_registry_t *registry, struct pollfd *pfd) {
	mutex_lock(&registry->mutex);

	if (pfd->revents & POLLNVAL || pfd->revents & POLLERR) {
		JLOG_ERROR("Error when polling socket");
		conn_mux_fail(registry);
		mutex_unlock(&registry->mutex);
		return -1;
	}

    registry_impl_t *impl = registry->impl;
	timestamp_t now = current_timestamp();
	expire_pending(impl, now);
	while (impl->ready_head) {
		pending_request_t *request = impl->ready_head;
		juice_agent_t *agent = request->agent;
		const addr_record_t *relay = request->relayed ? &request->relay : NULL;
		if (is_ready(agent) && map_source(registry, &request->src, relay, agent, now)) {
			conn_impl_t *connection = agent->conn_impl;
			if (agent_conn_recv(agent, request->data, request->size, &request->src) != 0)
				finish(connection);
			set_next_timestamp(connection, current_timestamp());
		}
		remove_pending(impl, request);
	}

#ifdef __linux__
	if (pfd->revents & POLLIN) {
		if (receive_batches(registry, now) < 0) {
			conn_mux_fail(registry);
			mutex_unlock(&registry->mutex);
			return -1;
		}
	} else {
		// Nothing came in, so senders need not keep taking turns
		atomic_store_explicit(&impl->draining, false, memory_order_relaxed);
	}
#else
	if (pfd->revents & POLLIN) {
		char buffer[BUFFER_SIZE];
		addr_record_t src;
		enum { receive_limit = 1000 };
		int left = receive_limit; // limit to ensure update is run and new agents are processed
		int ret;
		while (left--) {
			if ((ret = conn_mux_recv(registry, buffer, BUFFER_SIZE, &src)) <= 0) {
				break;
			}
			receive_datagram(registry, buffer, (size_t)ret, &src, now);
		}

		if (ret < 0) {
			conn_mux_fail(registry);
			mutex_unlock(&registry->mutex);
			return -1;
		}
	}
#endif

	timestamp_t due = current_timestamp();
	while (impl->timers_count > 0 && impl->timers[0]->next_timestamp <= due) {
		conn_impl_t *conn_impl = impl->timers[0];
		timer_remove(impl, conn_impl);
		if (agent_conn_update(conn_impl->agent, &conn_impl->next_timestamp) != 0) {
			JLOG_WARN("Agent update failed");
			conn_impl->finished = true;
		}
		if (!conn_impl->finished) {
			// Each connection updates at most once per pass
			if (conn_impl->next_timestamp <= due)
				conn_impl->next_timestamp = due + 1;
			timer_add(impl, conn_impl);
		}
	}

	mutex_unlock(&registry->mutex);
#ifdef __linux__
	if (pfd[1].revents & POLLIN) {
		uint64_t count;
		(void)!read(impl->wake_fd, &count, sizeof(count));
	}
	if (atomic_load_explicit(&impl->send_deadline, memory_order_acquire))
		mux_flush_queue(impl, pfd->revents & POLLOUT);
	mux_report_queue(impl);
#endif
	dispatch_pending(registry);
	return 0;
}

int conn_mux_recv(conn_registry_t *registry, char *buffer, size_t size, addr_record_t *src) {
	JLOG_VERBOSE("Receiving datagram");
	registry_impl_t *registry_impl = registry->impl;
	int len;
	while ((len = udp_recvfrom(registry_impl->sock, buffer, size, src)) == 0) {
		// Empty datagram (used to interrupt)
	}

	if (len < 0) {
		if (sockerrno == SEAGAIN || sockerrno == SEWOULDBLOCK) {
			JLOG_VERBOSE("No more datagrams to receive");
			return 0;
		}
		JLOG_ERROR("recvfrom failed, errno=%d", sockerrno);
		return -1;
	}

	addr_unmap_inet6_v4mapped((struct sockaddr *)&src->addr, &src->len);
	return len; // len > 0
}

void conn_mux_fail(conn_registry_t *registry) {
	for (int i = 0; i < registry->agents_size; ++i) {
		juice_agent_t *agent = registry->agents[i];
		if (is_ready(agent)) {
			conn_impl_t *conn_impl = agent->conn_impl;
			agent_conn_fail(agent);
			finish(conn_impl);
		}
	}
}

int conn_mux_run(conn_registry_t *registry) {
#ifdef __linux__
	struct pollfd pfd[2]; // the socket, then the send queue's eventfd
#else
	struct pollfd pfd[1];
#endif
	timestamp_t next_timestamp;
	while (conn_mux_prepare(registry, pfd, &next_timestamp) > 0) {
		timediff_t timediff = next_timestamp - current_timestamp();
		if (timediff < 0)
			timediff = 0;

		JLOG_VERBOSE("Entering poll for %d ms", (int)timediff);
		int ret = poll(pfd, sizeof(pfd) / sizeof(pfd[0]), (int)timediff);
		JLOG_VERBOSE("Leaving poll");
		if (ret < 0) {
			if (sockerrno == SEINTR || sockerrno == SEAGAIN) {
				JLOG_VERBOSE("poll interrupted");
				continue;
			} else {
				JLOG_FATAL("poll failed, errno=%d", sockerrno);
				break;
			}
		}

		if (conn_mux_process(registry, pfd) < 0)
			break;
	}

	JLOG_DEBUG("Leaving connections thread");
	return 0;
}

int conn_mux_init(juice_agent_t *agent, conn_registry_t *registry, udp_socket_config_t *config) {
	(void)config; // ignored, only the config from the first connection is used

	conn_impl_t *conn_impl = calloc(1, sizeof(conn_impl_t));
	if (!conn_impl) {
		JLOG_FATAL("Memory allocation failed for connection impl");
		return -1;
	}

	// Room for every agent, including this one which is not counted yet
	registry_impl_t *registry_impl = registry->impl;
	if (registry_impl->timers_size <= registry->agents_count) {
		int new_size = registry->agents_size > registry->agents_count ? registry->agents_size
		                                                             : registry->agents_count + 1;
		conn_impl_t **new_timers =
		    realloc(registry_impl->timers, new_size * sizeof(conn_impl_t *));
		if (!new_timers) {
			JLOG_FATAL("Memory allocation failed for timers");
			free(conn_impl);
			return -1;
		}
		registry_impl->timers = new_timers;
		registry_impl->timers_size = new_size;
	}

	conn_impl->registry = registry;
	conn_impl->agent = agent;
	conn_impl->timer_index = -1;
	agent->conn_impl = conn_impl;
	timer_add(registry_impl, conn_impl);
	return 0;
}

void conn_mux_cleanup(juice_agent_t *agent) {
	conn_impl_t *conn_impl = agent->conn_impl;
	conn_registry_t *registry = conn_impl->registry;

	mutex_lock(&registry->mutex);
	registry_impl_t *registry_impl = registry->impl;
	remove_map_entries(registry_impl, agent);
	timer_remove(registry_impl, conn_impl);
	pending_request_t *request = registry_impl->pending_head;
	while (request) {
		pending_request_t *next = request->next;
		if (request->agent == agent) remove_pending(registry_impl, request);
		request = next;
	}
	mutex_unlock(&registry->mutex);

	conn_mux_interrupt(agent);

	free(conn_impl->mapped_addrs);
	free(agent->conn_impl);
	agent->conn_impl = NULL;
}

void conn_mux_lock(juice_agent_t *agent) {
	conn_impl_t *conn_impl = agent->conn_impl;
	conn_registry_t *registry = conn_impl->registry;
	mutex_lock(&registry->mutex);
}

void conn_mux_unlock(juice_agent_t *agent) {
	conn_impl_t *conn_impl = agent->conn_impl;
	conn_registry_t *registry = conn_impl->registry;
	mutex_unlock(&registry->mutex);
}

int conn_mux_interrupt_registry(conn_registry_t *registry) {
	JLOG_VERBOSE("Interrupting connections thread");

	registry_impl_t *registry_impl = registry->impl;
#ifdef __linux__
	// Unlike a datagram to ourselves, this never waits on send_mutex
	if (registry_impl->wake_fd >= 0) {
		uint64_t one = 1;
		while (write(registry_impl->wake_fd, &one, sizeof(one)) < 0) {
			if (errno == EINTR)
				continue;
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				return 0; // the counter is full, so a wakeup is pending anyway
			JLOG_WARN("Failed to interrupt poll by triggering eventfd, errno=%d", errno);
			return -1;
		}
		return 0;
	}
#endif
	mutex_lock(&registry_impl->send_mutex);
	char dummy = 0; // Some C libraries might error out on NULL pointers
	if (udp_sendto_self(registry_impl->sock, &dummy, 0) < 0) {
		if (sockerrno != SEAGAIN && sockerrno != SEWOULDBLOCK) {
			JLOG_WARN("Failed to interrupt poll by triggering socket, errno=%d", sockerrno);
		}
		mutex_unlock(&registry_impl->send_mutex);
		return -1;
	}
	mutex_unlock(&registry_impl->send_mutex);
	return 0;
}

int conn_mux_interrupt(juice_agent_t *agent) {
	conn_impl_t *conn_impl = agent->conn_impl;
	conn_registry_t *registry = conn_impl->registry;

	mutex_lock(&registry->mutex);
	set_next_timestamp(conn_impl, current_timestamp());
	mutex_unlock(&registry->mutex);

	return conn_mux_interrupt_registry(registry);
}

#ifdef __linux__
typedef union mux_control {
	struct cmsghdr align;
	unsigned char bytes[CMSG_SPACE(sizeof(int))];
} mux_control_t;

// Never modify a shared socket's traffic class between sends. Linux uses
// IP_TOS for IPv4, including destinations mapped onto a dual-stack socket.
static void mux_prepare_message(struct msghdr *msg, struct iovec *iov, mux_control_t *control,
                                const char *data, size_t size, const addr_record_t *to, int ds) {
	iov->iov_base = (void *)data;
	iov->iov_len = size;
	memset(msg, 0, sizeof(*msg));
	msg->msg_name = (void *)&to->addr;
	msg->msg_namelen = to->len;
	msg->msg_iov = iov;
	msg->msg_iovlen = 1;
	if (ds != 0) {
		const struct sockaddr_in6 *v6 = (const struct sockaddr_in6 *)&to->addr;
		const bool ipv6 = to->addr.ss_family == AF_INET6 && !IN6_IS_ADDR_V4MAPPED(&v6->sin6_addr);
		memset(control, 0, sizeof(*control));
		msg->msg_control = control->bytes;
		msg->msg_controllen = sizeof(control->bytes);
		struct cmsghdr *c = CMSG_FIRSTHDR(msg);
		c->cmsg_level = ipv6 ? IPPROTO_IPV6 : IPPROTO_IP;
		c->cmsg_type = ipv6 ? IPV6_TCLASS : IP_TOS;
		c->cmsg_len = CMSG_LEN(sizeof(ds));
		memcpy(CMSG_DATA(c), &ds, sizeof(ds));
	}
}

static int mux_send_datagram(socket_t sock, const char *data, size_t size,
                             const addr_record_t *to, int ds) {
	struct msghdr msg;
	struct iovec iov;
	mux_control_t control;
	mux_prepare_message(&msg, &iov, &control, data, size, to, ds);
	return (int)sendmsg(sock, &msg, 0);
}

// Both FIFOs have monotonic deadlines. Requires send_mutex.
static send_queue_t *mux_oldest_queue(registry_impl_t *impl) {
	if (!impl->checks.head)
		return &impl->data;
	if (!impl->data.head || impl->checks.head->deadline <= impl->data.head->deadline)
		return &impl->checks;
	return &impl->data;
}

// Made before taking send_mutex, so the lock is never held across malloc
static queued_datagram_t *mux_new_datagram(const char *data, size_t size, const addr_record_t *to,
                                           int ds) {
	if (size > SEND_QUEUE_BYTES - sizeof(queued_datagram_t))
		return NULL;
	queued_datagram_t *datagram = malloc(sizeof(queued_datagram_t) + size);
	if (!datagram)
		return NULL;
	datagram->next = NULL;
	datagram->to = *to;
	datagram->ds = ds;
	datagram->size = size;
	memcpy(datagram->data, data, size);
	return datagram;
}

// Requires send_mutex. Charge the allocation, including the header, even for empty or tiny datagrams.
// Sets wake when the mux thread needs waking, which is left for after the lock.
static bool mux_queue_datagram(registry_impl_t *impl, queued_datagram_t *datagram, bool check,
                               bool *wake) {
	size_t bytes = sizeof(queued_datagram_t) + datagram->size;
	send_queue_t *queue = check ? &impl->checks : &impl->data;
	if (impl->wake_fd < 0 ||
	    queue->bytes + bytes > (check ? SEND_CHECK_BYTES : SEND_QUEUE_BYTES - SEND_CHECK_BYTES))
		return false;
	datagram->deadline = current_timestamp() + SEND_WAIT_MS;
	atomic_fetch_add_explicit(&impl->send_queued, 1, memory_order_relaxed);

	// Otherwise the mux thread already has a deadline, and looks again after its batch
	bool started = !impl->checks.head && !impl->data.head && !impl->checks_inflight &&
	               !impl->data_inflight;
	datagram->next = NULL;
	if (queue->tail)
		queue->tail->next = datagram;
	else
		queue->head = datagram;
	queue->tail = datagram;
	queue->bytes += bytes;
	if (started) {
		atomic_store_explicit(&impl->send_deadline, datagram->deadline, memory_order_release);
		*wake = true;
	}
	return true;
}

static void mux_wake_queue(registry_impl_t *impl) {
	uint64_t one = 1;
	while (write(impl->wake_fd, &one, sizeof(one)) < 0 && errno == EINTR) {}
}

// Requires send_mutex. Drops the oldest head if it waited too long, or else sends the head of either queue
// in turn. A head is only unlinked once sent, under the lock, so nobody sends it twice or overtakes it.
// What it unlinks goes onto done, to be freed after the lock. Returns 1 after a step, 0 when there is
// none to take, -1 when the buffer is full.
static int mux_drain_step(registry_impl_t *impl, bool writable, int *dropped,
                          queued_datagram_t **done) {
	// The mux thread is sending the datagrams before these
	if (impl->checks_inflight || impl->data_inflight)
		return 0;
	send_queue_t *queue = mux_oldest_queue(impl);
	if (!queue->head)
		return 0;
	if (queue->head->deadline <= current_timestamp()) {
		++*dropped;
		atomic_fetch_add_explicit(&impl->send_expired, 1, memory_order_relaxed);
	} else {
		if (!writable)
			return 0;
		bool check = impl->checks.head && !(impl->data_turn && impl->data.head);
		queue = check ? &impl->checks : &impl->data;
		queued_datagram_t *datagram = queue->head;
		if (mux_send_datagram(impl->sock, datagram->data, datagram->size, &datagram->to,
		                      datagram->ds) < 0) {
			int err = sockerrno;
			if (err == SEAGAIN || err == SEWOULDBLOCK) {
				atomic_store_explicit(&impl->send_full, true, memory_order_relaxed);
				return -1;
			}
			JLOG_WARN("Send failed, errno=%d", err);
		} else {
			atomic_fetch_add_explicit(&impl->send_retried, 1, memory_order_relaxed);
		}
		impl->data_turn = check;
	}
	queued_datagram_t *datagram = mux_unlink_head(queue);
	datagram->next = *done;
	*done = datagram;
	queued_datagram_t *oldest = mux_oldest_queue(impl)->head;
	atomic_store_explicit(&impl->send_deadline, oldest ? oldest->deadline : 0, memory_order_release);
	return 1;
}

// Requires send_mutex. Unlinks up to SEND_EXPIRE_LIMIT heads that waited too long onto expired.
static int mux_expire_heads(registry_impl_t *impl, timestamp_t now, queued_datagram_t **expired) {
	int dropped = 0;
	send_queue_t *queues[2] = {&impl->checks, &impl->data};
	for (int i = 0; i < 2; ++i) {
		send_queue_t *queue = queues[i];
		while (dropped < SEND_EXPIRE_LIMIT && queue->head && queue->head->deadline <= now) {
			queued_datagram_t *datagram = mux_unlink_head(queue);
			datagram->next = *expired;
			*expired = datagram;
			++dropped;
		}
	}
	queued_datagram_t *oldest = mux_oldest_queue(impl)->head;
	atomic_store_explicit(&impl->send_deadline, oldest ? oldest->deadline : 0, memory_order_release);
	return dropped;
}

typedef struct send_batch {
	queued_datagram_t *datagrams[SEND_FLUSH_BATCH];
	bool checks[SEND_FLUSH_BATCH]; // whether each came from the checks
	int count;
} send_batch_t;

// Requires send_mutex. Takes up to max heads for one sendmmsg, checks and data in turn as
// mux_drain_step takes them. They stay counted in their queue's bytes, and in flight so nobody
// sends past them, until mux_return_batch.
static void mux_take_batch(registry_impl_t *impl, send_batch_t *batch, int max) {
	batch->count = 0;
	while (batch->count < max) {
		bool check = impl->checks.head && !(impl->data_turn && impl->data.head);
		send_queue_t *queue = check ? &impl->checks : &impl->data;
		queued_datagram_t *datagram = queue->head;
		if (!datagram)
			break;
		queue->head = datagram->next;
		if (!queue->head)
			queue->tail = NULL;
		datagram->next = NULL;
		batch->datagrams[batch->count] = datagram;
		batch->checks[batch->count] = check;
		++batch->count;
		impl->data_turn = check;
		if (check)
			impl->checks_inflight = true;
		else
			impl->data_inflight = true;
	}
}

// Sends a batch without send_mutex, stopping at the first datagram the buffer refuses. Returns how
// many are done with, sent or failed for good, and counts the sent ones in sent.
static int mux_send_batch(registry_impl_t *impl, const send_batch_t *batch, int *sent) {
	struct mmsghdr messages[SEND_FLUSH_BATCH];
	struct iovec iovs[SEND_FLUSH_BATCH];
	mux_control_t controls[SEND_FLUSH_BATCH];
	for (int i = 0; i < batch->count; ++i) {
		const queued_datagram_t *datagram = batch->datagrams[i];
		mux_prepare_message(&messages[i].msg_hdr, iovs + i, controls + i, datagram->data,
		                    datagram->size, &datagram->to, datagram->ds);
		messages[i].msg_len = 0;
	}

	int done = 0;
	while (done < batch->count) {
		int n = sendmmsg(impl->sock, messages + done, (unsigned int)(batch->count - done), 0);
		if (n > 0) {
			done += n;
			*sent += n;
			continue;
		}
		int err = sockerrno;
		if (n == 0 || err == SEAGAIN || err == SEWOULDBLOCK) {
			atomic_store_explicit(&impl->send_full, true, memory_order_relaxed);
			break;
		}
		if (err == SEINTR)
			continue;
		// The first datagram failed for good, so drop it like a single send would
		JLOG_WARN("Send failed, errno=%d", err);
		++done;
	}
	return done;
}

// Requires send_mutex. Releases the bytes of the first done datagrams, puts the rest back at the
// heads of their queues in order, with the turn as it was before them, and ends the flight.
static void mux_return_batch(registry_impl_t *impl, const send_batch_t *batch, int done) {
	for (int i = 0; i < done; ++i) {
		const queued_datagram_t *datagram = batch->datagrams[i];
		send_queue_t *queue = batch->checks[i] ? &impl->checks : &impl->data;
		queue->bytes -= sizeof(*datagram) + datagram->size;
	}
	for (int i = batch->count - 1; i >= done; --i) {
		queued_datagram_t *datagram = batch->datagrams[i];
		send_queue_t *queue = batch->checks[i] ? &impl->checks : &impl->data;
		datagram->next = queue->head;
		queue->head = datagram;
		if (!queue->tail)
			queue->tail = datagram;
	}
	if (done < batch->count)
		impl->data_turn = !batch->checks[done];
	impl->checks_inflight = false;
	impl->data_inflight = false;
	queued_datagram_t *oldest = mux_oldest_queue(impl)->head;
	atomic_store_explicit(&impl->send_deadline, oldest ? oldest->deadline : 0, memory_order_release);
}

// The mux thread drains what senders left once poll reports the buffer half free, and drops what waited
// too long even if it never does. It sends in batches without send_mutex, and stops after
// SEND_FLUSH_LIMIT datagrams or SEND_FLUSH_TIME_LIMIT_MS, so receiving and ICE timers get their turn.
static void mux_flush_queue(registry_impl_t *impl, bool writable) {
	if (writable)
		atomic_store_explicit(&impl->send_full, false, memory_order_relaxed);

	timestamp_t start = current_timestamp();
	queued_datagram_t *expired = NULL;
	mutex_lock(&impl->send_mutex);
	int dropped = mux_expire_heads(impl, start, &expired);
	bool waiting = impl->checks.head || impl->data.head;
	mutex_unlock(&impl->send_mutex);
	mux_free_list(expired);
	if (dropped > 0) {
		atomic_fetch_add_explicit(&impl->send_expired, (uint64_t)dropped, memory_order_relaxed);
		JLOG_INFO("Dropped %d datagrams that found no room in the send buffer for %d ms", dropped,
		          SEND_WAIT_MS);
	}
	if (!writable || !waiting || dropped >= SEND_EXPIRE_LIMIT)
		return;

	int flushed = 0;
	int sent = 0;
	send_batch_t batch;
	while (waiting && flushed < SEND_FLUSH_LIMIT &&
	       current_timestamp() - start < SEND_FLUSH_TIME_LIMIT_MS) {
		mutex_lock(&impl->send_mutex);
		mux_take_batch(impl, &batch,
		               SEND_FLUSH_LIMIT - flushed < SEND_FLUSH_BATCH ? SEND_FLUSH_LIMIT - flushed
		                                                             : SEND_FLUSH_BATCH);
		mutex_unlock(&impl->send_mutex);
		if (batch.count == 0)
			break;

		int done = mux_send_batch(impl, &batch, &sent);
		mutex_lock(&impl->send_mutex);
		mux_return_batch(impl, &batch, done);
		waiting = impl->checks.head || impl->data.head;
		mutex_unlock(&impl->send_mutex);
		for (int i = 0; i < done; ++i)
			free(batch.datagrams[i]);
		flushed += done;
		if (done < batch.count)
			break; // the buffer is full again
	}
	if (sent > 0)
		atomic_fetch_add_explicit(&impl->send_retried, (uint64_t)sent, memory_order_relaxed);
}

// Logs the send counters every 10 seconds, while anything new got queued or dropped
static void mux_report_queue(registry_impl_t *impl) {
	timestamp_t now = current_timestamp();
	if (now < impl->send_report_at)
		return;
	impl->send_report_at = now + 10000;
	uint64_t refused = atomic_load_explicit(&impl->send_refused, memory_order_relaxed);
	uint64_t queued = atomic_load_explicit(&impl->send_queued, memory_order_relaxed);
	uint64_t retried = atomic_load_explicit(&impl->send_retried, memory_order_relaxed);
	uint64_t expired = atomic_load_explicit(&impl->send_expired, memory_order_relaxed);
	uint64_t overflowed = atomic_load_explicit(&impl->send_overflowed, memory_order_relaxed);
	if (queued + overflowed == impl->send_reported)
		return;
	impl->send_reported = queued + overflowed;
	JLOG_INFO("Send buffer since start: %llu refused, %llu queued, %llu retried, %llu expired, "
	          "%llu dropped as the queues were full",
	          (unsigned long long)refused, (unsigned long long)queued, (unsigned long long)retried,
	          (unsigned long long)expired, (unsigned long long)overflowed);
}
#endif

int conn_mux_send(juice_agent_t *agent, const addr_record_t *dst, const char *data, size_t size,
                  int ds) {
	conn_impl_t *conn_impl = agent->conn_impl;
	registry_impl_t *registry_impl = conn_impl->registry->impl;

#ifdef __linux__
	// Parallel senders can fill the socket's send buffer. A refused datagram is queued for the mux
	// thread rather than waited on, as callers hold locks every connection needs: libdatachannel's
	// SCTP instance registry, its SCTP write and DTLS mutexes, and the registry lock for checks.
	addr_record_t relay;
	const addr_record_t *to = dst;
	if (atomic_load_explicit(&registry_impl->atomic_proxy, memory_order_acquire)) {
		pthread_rwlock_rdlock(&registry_impl->proxy_rwlock);
		mux_proxy_t *proxy =
		    atomic_load_explicit(&registry_impl->atomic_proxy, memory_order_relaxed);
		if (proxy) {
			to = mux_proxy_route(proxy, dst, data, size);
			if (to && to != dst) {
				relay = *to;
				to = &relay;
			}
		}
		pthread_rwlock_unlock(&registry_impl->proxy_rwlock);
		if (!to)
			return (int)size; // no relay route
	}

	// Checks can bypass queued data, but never an earlier queued check. The queues are only
	// looked at under send_mutex once send_deadline says they hold something.
	const bool check = is_stun_datagram(data, size);
	int ret, err;
	queued_datagram_t *datagram = NULL; // made before the lock when it will probably wait
	bool queued = false;
	bool wake = false;
	bool queues = atomic_load_explicit(&registry_impl->send_deadline, memory_order_acquire) != 0;
	if (queues) {
		datagram = mux_new_datagram(data, size, to, ds);
		mutex_lock(&registry_impl->send_mutex);
		queues = registry_impl->checks.head || registry_impl->checks_inflight ||
		         (!check && (registry_impl->data.head || registry_impl->data_inflight));
		if (!queues)
			mutex_unlock(&registry_impl->send_mutex);
	}
	if (queues) {
		queued_datagram_t *done = NULL;
		queued = datagram && mux_queue_datagram(registry_impl, datagram, check, &wake);
		// While the buffer has room, the backlog drains at the rate of every sender, not only the mux's
		if (!atomic_load_explicit(&registry_impl->send_full, memory_order_relaxed)) {
			int dropped = 0;
			for (int i = 0; i < SEND_DRAIN_LIMIT && mux_drain_step(registry_impl, true, &dropped, &done) > 0; ++i) {
			}
			if (!queued)
				queued = datagram && mux_queue_datagram(registry_impl, datagram, check, &wake);
		}
		mutex_unlock(&registry_impl->send_mutex);
		mux_free_list(done);
		ret = queued ? (int)size : -1;
		err = queued ? 0 : SEAGAIN;
	} else {
		// Give the mux time to drain bursts of checks and acknowledgments. This
		// hint never changes socket ownership or the lifetime of a route.
		bool draining = atomic_load_explicit(&registry_impl->draining, memory_order_relaxed);
		if (draining)
			mutex_lock(&registry_impl->send_mutex);
		ret = mux_send_datagram(registry_impl->sock, data, size, to, ds);
		err = ret < 0 ? sockerrno : 0;
		if (err == SEAGAIN || err == SEWOULDBLOCK) {
			atomic_store_explicit(&registry_impl->send_full, true, memory_order_relaxed);
			atomic_fetch_add_explicit(&registry_impl->send_refused, 1, memory_order_relaxed);
			if (!datagram)
				datagram = mux_new_datagram(data, size, to, ds);
			if (!draining)
				mutex_lock(&registry_impl->send_mutex);
			queued = datagram && mux_queue_datagram(registry_impl, datagram, check, &wake);
			mutex_unlock(&registry_impl->send_mutex);
			if (queued) {
				ret = (int)size;
				err = 0;
			}
		} else if (draining) {
			mutex_unlock(&registry_impl->send_mutex);
		}
	}
	if (wake)
		mux_wake_queue(registry_impl);
	if (!queued)
		free(datagram);
	// Refused, and the queues had no room for it either
	if (ret < 0 && (err == SEAGAIN || err == SEWOULDBLOCK))
		atomic_fetch_add_explicit(&registry_impl->send_overflowed, 1, memory_order_relaxed);
#else
	mutex_lock(&registry_impl->send_mutex);

	if (registry_impl->send_ds >= 0 && registry_impl->send_ds != ds) {
		JLOG_VERBOSE("Setting Differentiated Services field to 0x%X", ds);
		if (udp_set_diffserv(registry_impl->sock, ds) == 0)
			registry_impl->send_ds = ds;
		else
			registry_impl->send_ds = -1; // disable for next time
	}

	JLOG_VERBOSE("Sending datagram, size=%d", size);

	const addr_record_t *to =
	    registry_impl->proxy ? mux_proxy_route(registry_impl->proxy, dst, data, size) : dst;
	if (!to) {
		JLOG_VERBOSE("Dropping datagram to a destination no relay routes");
		mutex_unlock(&registry_impl->send_mutex);
		return (int)size; // lost, as far as the agent can tell
	}
	int ret = udp_sendto(registry_impl->sock, data, size, to);
	int err = ret < 0 ? sockerrno : 0;
	mutex_unlock(&registry_impl->send_mutex);
#endif
	if (ret < 0) {
		ret = -err;
		if (err == SEAGAIN || err == SEWOULDBLOCK)
			JLOG_INFO("Send failed, buffer is full");
		else if (err == SEMSGSIZE)
			JLOG_WARN("Send failed, datagram is too large");
		else
			JLOG_WARN("Send failed, errno=%d", err);
	}

	return ret;
}

int conn_mux_get_addrs(juice_agent_t *agent, addr_record_t *records, size_t size) {
	conn_impl_t *conn_impl = agent->conn_impl;
	registry_impl_t *registry_impl = conn_impl->registry->impl;

	return udp_get_addrs(registry_impl->sock, records, size);
}

int conn_mux_stop_listen(conn_registry_t *registry) {
	registry_impl_t *registry_impl = registry->impl;
	if (!registry_impl) {
		JLOG_VERBOSE("conn_mux_stop_listen No registry impl found");
		return -1;
	}

	JLOG_VERBOSE("conn_mux_stop_listen Removing mux handler callback");
	registry_impl->cb_mux_incoming = NULL;
	registry_impl->mux_incoming_user_ptr = NULL;

	return conn_mux_interrupt_registry(registry);
}

int conn_mux_listen(conn_registry_t *registry, juice_cb_mux_incoming_t cb, void *user_ptr) {
	if (!cb) {
		return conn_mux_stop_listen(registry);
	}

	registry_impl_t *registry_impl = registry->impl;
	if (!registry_impl) {
		JLOG_VERBOSE("conn_mux_listen No registry impl found");
		return -1;
	}

	if (registry_impl->cb_mux_incoming || registry_impl->pending_required) {
		JLOG_VERBOSE("conn_mux_listen Callback already registered\n");
		return -1;
	}

	registry_impl->cb_mux_incoming = cb;
	registry_impl->mux_incoming_user_ptr = user_ptr;

	return 0;
}

bool conn_mux_can_release_registry(conn_registry_t *registry) {
	registry_impl_t *registry_impl = registry->impl;

	if (!registry_impl) {
		JLOG_VERBOSE("conn_mux_can_release_registry No registry impl found");
		return true;
	}

	return registry_impl->cb_mux_incoming == NULL && registry_impl->cb_mux_pending == NULL &&
	       !registry_impl->pending_closing && !registry_impl->proxy;
}

int conn_mux_listen_pending(conn_registry_t *registry, const juice_mux_pending_config_t *config,
                           juice_cb_mux_pending_t cb, void *user_ptr) {
	registry_impl_t *impl = registry->impl;
	if (!cb || impl->cb_mux_incoming || impl->cb_mux_pending || impl->pending_closing)
		return JUICE_ERR_NOT_AVAIL;
	unsigned int limit = config && config->max_pending ? config->max_pending : 256;
	unsigned int timeout = config && config->timeout_ms ? config->timeout_ms : 5000;
	if (limit > 4096 || timeout > 30000) return JUICE_ERR_INVALID;
	unsigned int buckets = 1;
	while (buckets < limit * 2) buckets *= 2;
	pending_request_t **table = calloc(buckets, sizeof(*table));
	pending_request_t **ids = calloc(buckets, sizeof(*ids));
	if (!table || !ids) { free(table); free(ids); return JUICE_ERR_FAILED; }
	free(impl->pending_buckets);
	free(impl->pending_ids);
	impl->pending_buckets = table;
	impl->pending_ids = ids;
	impl->pending_bucket_count = buckets;
	// Already-attached requests belong to their agents, even across listener stop.
	for (pending_request_t *request = impl->pending_head; request; request = request->next) {
		unsigned long bucket = pending_hash(&request->src, request->local_ufrag,
		                                   request->remote_ufrag) % buckets;
		request->hash_next = table[bucket];
		table[bucket] = request;
		request->id_next = ids[request->id % buckets];
		ids[request->id % buckets] = request;
	}
	impl->max_pending = limit;
	impl->pending_timeout_ms = timeout;
	impl->pending_required = true;
	impl->cb_mux_pending = cb;
	impl->mux_pending_user_ptr = user_ptr;
	return 0;
}

int conn_mux_begin_stop_pending(conn_registry_t *registry) {
	registry_impl_t *impl = registry->impl;
#ifdef _WIN32
	if (GetCurrentThreadId() == GetThreadId(impl->thread)) return JUICE_ERR_INVALID;
#else
	if (pthread_equal(pthread_self(), impl->thread)) return JUICE_ERR_INVALID;
#endif
	if (!impl->cb_mux_pending || impl->pending_closing) return JUICE_ERR_NOT_AVAIL;
	impl->pending_closing = true; // Keeps the registry alive until callback completion.
	impl->cb_mux_pending = NULL;
	impl->mux_pending_user_ptr = NULL;
	destroy_admission(impl);
	pending_request_t *request = impl->pending_head;
	while (request) {
		pending_request_t *next = request->next;
		if (!request->agent) remove_pending(impl, request);
		request = next;
	}
	return 0;
}

void conn_mux_wait_pending_callbacks(conn_registry_t *registry) {
	registry_impl_t *impl = registry->impl;
	mutex_lock(&impl->callback_mutex);
	mutex_unlock(&impl->callback_mutex);
}

void conn_mux_finish_stop_pending(conn_registry_t *registry) {
	registry_impl_t *impl = registry->impl;
	impl->pending_closing = false;
	conn_mux_interrupt_registry(registry);
}

int conn_mux_verify_request(conn_registry_t *registry, uint64_t id, const char *password) {
	registry_impl_t *impl = registry->impl;
	expire_pending(impl, current_timestamp());
	pending_request_t *request = pending_by_id(impl, id);
	if (!request || request->verified || !request->notified) return JUICE_ERR_NOT_AVAIL;
	map_entry_t *entry = find_map_entry(impl, &request->src, false);
	stun_message_t message;
	if ((entry && entry->type == MAP_ENTRY_TYPE_FULL) ||
	    stun_read(request->data, request->size, &message) < 0 ||
	    !stun_check_integrity(request->data, request->size, &message, password)) {
		++impl->rejected;
		remove_pending(impl, request);
		return JUICE_ERR_FAILED;
	}
	strcpy(request->password, password);
	request->verified = true;
	return 0;
}

int conn_mux_attach_request(conn_registry_t *registry, uint64_t id, juice_agent_t *agent) {
	registry_impl_t *impl = registry->impl;
	expire_pending(impl, current_timestamp());
	pending_request_t *request = pending_by_id(impl, id);
	if (!request || !request->verified || request->agent) return JUICE_ERR_NOT_AVAIL;
	if (agent->registry != registry || agent->config.mux_direct || !is_ready(agent) ||
	    strcmp(agent->local.ice_ufrag, request->local_ufrag) != 0 ||
	    strcmp(agent->remote.ice_ufrag, request->remote_ufrag) != 0 ||
	    strcmp(agent->local.ice_pwd, request->password) != 0) return JUICE_ERR_INVALID;
	map_entry_t *entry = find_map_entry(impl, &request->src, false);
	if (entry && entry->type == MAP_ENTRY_TYPE_FULL) return JUICE_ERR_NOT_AVAIL;
	for (pending_request_t *other = impl->ready_head; other; other = other->work_next)
		if (addr_record_is_equal(&request->src, &other->src, true))
			return JUICE_ERR_NOT_AVAIL;
	if (conn_mux_interrupt_registry(registry) != 0) return JUICE_ERR_FAILED;
	remove_expiry(impl, request);
	request->agent = agent;
	append_work(&impl->ready_head, &impl->ready_tail, request);
	return 0;
}

int conn_mux_reject_request(conn_registry_t *registry, uint64_t id) {
	registry_impl_t *impl = registry->impl;
	pending_request_t *request = pending_by_id(impl, id);
	if (!request || request->agent) return JUICE_ERR_NOT_AVAIL;
	++impl->rejected;
	remove_pending(impl, request);
	return 0;
}

void conn_mux_get_stats(conn_registry_t *registry, juice_mux_stats_t *stats) {
	registry_impl_t *impl = registry->impl;
	*stats = (juice_mux_stats_t){
	    .received = impl->received,
	    .rejected = impl->rejected,
	    .agents = registry->agents_count,
	    .mapped_tuples = impl->map_count,
	    .pending = impl->pending_count,
	    .notifications = impl->notifications,
	    .duplicates = impl->duplicates,
	};
#ifdef __linux__
	stats->send_refused = atomic_load_explicit(&impl->send_refused, memory_order_relaxed);
	stats->send_queued = atomic_load_explicit(&impl->send_queued, memory_order_relaxed);
	stats->send_retried = atomic_load_explicit(&impl->send_retried, memory_order_relaxed);
	stats->send_expired = atomic_load_explicit(&impl->send_expired, memory_order_relaxed);
	stats->send_overflowed = atomic_load_explicit(&impl->send_overflowed, memory_order_relaxed);
#endif
}

int conn_mux_set_admission(conn_registry_t *registry, const juice_mux_admission_t *config) {
	registry_impl_t *impl = registry->impl;
	if (!impl->cb_mux_pending || impl->pending_closing) return JUICE_ERR_NOT_AVAIL;
	if (!config) {
		destroy_admission(impl);
		return 0;
	}
	if (config->context_size > MAX_ADMISSION_CONTEXT || (config->context_size && !config->context) ||
	    config->keys_count < 0 || config->keys_count > MAX_ADMISSION_KEYS ||
	    (config->keys_count && !config->keys))
		return JUICE_ERR_INVALID;
	for (int i = 0; i < config->keys_count; ++i) {
		const juice_mux_admission_key_t *key = &config->keys[i];
		size_t prefix = key->ufrag_prefix ? strlen(key->ufrag_prefix) : 0;
		if (prefix < 1 || prefix > MAX_ADMISSION_PREFIX || !key->secret || key->secret_size < 1 ||
		    key->secret_size > MAX_ADMISSION_SECRET)
			return JUICE_ERR_INVALID;
	}
	admission_t *admission = calloc(1, sizeof(*admission));
	if (!admission) return JUICE_ERR_FAILED;
	admission->context_size = config->context_size;
	if (config->context_size) memcpy(admission->context, config->context, config->context_size);
	admission->keys_count = config->keys_count;
	for (int i = 0; i < config->keys_count; ++i) {
		strcpy(admission->keys[i].prefix, config->keys[i].ufrag_prefix);
		admission->keys[i].secret_size = config->keys[i].secret_size;
		memcpy(admission->keys[i].secret, config->keys[i].secret, config->keys[i].secret_size);
	}
	destroy_admission(impl);
	impl->admission = admission;
	return 0;
}

// Whether an agent that could still hear from the client is mapped to it. A failed agent lost ICE
// consent, which only the client's own credentials renew.
static bool client_alive(const addr_record_t *client, void *ptr) {
	registry_impl_t *impl = ((conn_registry_t *)ptr)->impl;
	map_entry_t *entry = find_map_entry(impl, client, false);
	return entry && entry->type == MAP_ENTRY_TYPE_FULL && is_ready(entry->agent) &&
	       entry->agent->state != JUICE_STATE_FAILED;
}

int conn_mux_set_proxy_protocol(conn_registry_t *registry, const char *const *proxies,
                                size_t count) {
	// The caller holds the registry lock, so nothing receives meanwhile
	registry_impl_t *impl = registry->impl;
	mux_proxy_t *proxy = NULL;
	if (count) {
		int ret = mux_proxy_create(proxies, count, &impl->send_mutex, client_alive, registry,
		                           impl->proxy, &proxy);
		if (ret != 0)
			return ret;
#ifdef __linux__
		mux_proxy_set_rwlock(proxy, &impl->proxy_rwlock);
#endif
	}
#ifdef __linux__
	pthread_rwlock_wrlock(&impl->proxy_rwlock);
	mux_proxy_t *previous = impl->proxy;
	impl->proxy = proxy;
	atomic_store_explicit(&impl->atomic_proxy, proxy, memory_order_release);
	pthread_rwlock_unlock(&impl->proxy_rwlock);
#else
	mutex_lock(&impl->send_mutex);
	mux_proxy_t *previous = impl->proxy;
	impl->proxy = proxy;
	mutex_unlock(&impl->send_mutex);
#endif
	mux_proxy_destroy(previous);
	// So the thread sees whether it is still needed. A failure logs, and its poll times out anyway.
	conn_mux_interrupt_registry(registry);
	return 0;
}

int conn_mux_get_proxy_relay(conn_registry_t *registry, const addr_record_t *client,
                             addr_record_t *relay) {
	// The caller holds the registry lock, which keeps the proxy, and routing runs under the proxy
	// lock (send_mutex off Linux)
	registry_impl_t *impl = registry->impl;
	int result = JUICE_ERR_NOT_AVAIL;
#ifdef __linux__
	pthread_rwlock_rdlock(&impl->proxy_rwlock);
#else
	mutex_lock(&impl->send_mutex);
#endif
	const addr_record_t *found = impl->proxy ? mux_proxy_relay(impl->proxy, client) : NULL;
	if (found) {
		*relay = *found;
		result = 0;
	}
#ifdef __linux__
	pthread_rwlock_unlock(&impl->proxy_rwlock);
#else
	mutex_unlock(&impl->send_mutex);
#endif
	if (result == 0 || !impl->proxy)
		return result;
	// A held request names its relay too, though the relay only routes the client once attached
	for (pending_request_t *request = impl->pending_tail; request; request = request->previous) {
		if (request->relayed && addr_record_is_equal(&request->src, client, true)) {
			*relay = request->relay;
			return 0;
		}
	}
	return result;
}
