/* SPDX-License-Identifier: MPL-2.0 */
// Queued checks and data take turns, whether senders or the mux thread's batches take them, and
// each has its own room.
#include "conn_mux.c"
#include "mux_test_helpers.h"

static bool queue(registry_impl_t *impl, const addr_record_t *to, char type) {
	bool wake = false;
	queued_datagram_t *datagram = mux_new_datagram(&type, 1, to, 0);
	assert(datagram);
	if (!mux_queue_datagram(impl, datagram, type == 'c', &wake)) {
		free(datagram);
		return false;
	}
	datagram->deadline += 60000; // none expires in the test
	return true;
}

static void expect_sent(registry_impl_t *impl, int fd, const char *types) {
	int dropped = 0;
	queued_datagram_t *done = NULL;
	for (const char *type = types; *type; ++type) {
		char received;
		assert(mux_drain_step(impl, true, &dropped, &done) == 1);
		assert(recv(fd, &received, 1, 0) == 1 && received == *type);
	}
	assert(mux_drain_step(impl, true, &dropped, &done) == 0 && dropped == 0);
	mux_free_list(done);
}

static void queue_mix(registry_impl_t *impl, const addr_record_t *to) {
	impl->data_turn = false; // start on a check, whatever the last case left
	for (int i = 0; i < 4; ++i)
		assert(queue(impl, to, 'c'));
	for (int i = 0; i < 2; ++i)
		assert(queue(impl, to, 'd'));
}

static void expect_flushed(registry_impl_t *impl, int fd, const char *types) {
	mux_flush_queue(impl, true);
	for (const char *type = types; *type; ++type) {
		char received;
		assert(recv(fd, &received, 1, 0) == 1 && received == *type);
	}
	assert(!impl->checks.head && !impl->data.head);
	assert(impl->checks.bytes + impl->data.bytes == 0);
	assert(!impl->checks_inflight && !impl->data_inflight);
	assert(atomic_load(&impl->send_deadline) == 0);
}

static void clear(send_queue_t *queue) {
	while (queue->head)
		mux_pop_datagram(queue);
	assert(queue->bytes == 0);
}

int main(void) {
	uint16_t port, source;
	int fd = test_socket(&port);
	registry_impl_t impl = {0};
	impl.sock = test_socket(&source);
	impl.wake_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	assert(impl.wake_fd >= 0);
	mutex_init(&impl.send_mutex, 0);
	addr_record_t to = {.len = sizeof(struct sockaddr_in), .socktype = SOCK_DGRAM};
	assert(getsockname(fd, (struct sockaddr *)&to.addr, &to.len) == 0);

	queue_mix(&impl, &to);
	expect_sent(&impl, fd, "cdcdcc");

	queue_mix(&impl, &to);
	expect_flushed(&impl, fd, "cdcdcc");

	// Senders leave a batch in flight alone, and what the buffer refused of it goes back in order,
	// with the turn it had
	queue_mix(&impl, &to);
	send_batch_t batch;
	mux_take_batch(&impl, &batch, SEND_FLUSH_BATCH);
	assert(batch.count == 6 && impl.checks_inflight && impl.data_inflight);
	for (int i = 0; i < batch.count; ++i)
		assert(batch.datagrams[i]->data[0] == "cdcdcc"[i]);
	int dropped = 0;
	queued_datagram_t *done = NULL;
	assert(mux_drain_step(&impl, true, &dropped, &done) == 0 && !done);
	mux_return_batch(&impl, &batch, 1);
	free(batch.datagrams[0]);
	expect_sent(&impl, fd, "dcdcc");
	assert(impl.checks.bytes + impl.data.bytes == 0);

	while (queue(&impl, &to, 'c')) {
	}
	assert(queue(&impl, &to, 'd'));
	clear(&impl.checks);
	while (queue(&impl, &to, 'd')) {
	}
	assert(queue(&impl, &to, 'c'));
	assert(impl.checks.bytes + impl.data.bytes <= SEND_QUEUE_BYTES);
	clear(&impl.checks);
	clear(&impl.data);

	mutex_destroy(&impl.send_mutex);
	close(impl.wake_fd);
	close(impl.sock);
	close(fd);
	printf("Success\n");
	return 0;
}
