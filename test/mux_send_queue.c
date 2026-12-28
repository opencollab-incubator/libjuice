/* SPDX-License-Identifier: MPL-2.0 */
// Queued checks and data take turns, and each has its own room.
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
	addr_record_t to = {.len = sizeof(struct sockaddr_in), .socktype = SOCK_DGRAM};
	assert(getsockname(fd, (struct sockaddr *)&to.addr, &to.len) == 0);

	for (int i = 0; i < 4; ++i)
		assert(queue(&impl, &to, 'c'));
	for (int i = 0; i < 2; ++i)
		assert(queue(&impl, &to, 'd'));
	expect_sent(&impl, fd, "cdcdcc");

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

	close(impl.wake_fd);
	close(impl.sock);
	close(fd);
	printf("Success\n");
	return 0;
}
