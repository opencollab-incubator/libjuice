/* SPDX-License-Identifier: MPL-2.0 */
#include "mux_test_helpers.h"

static atomic_bool failed = false;

static void state_changed(juice_agent_t *agent, juice_state_t state, void *ptr) {
	(void)agent;
	(void)ptr;
	if (state == JUICE_STATE_FAILED)
		atomic_store(&failed, true);
}

static void respond(int fd, const stun_message_t *request, const addr_record_t *source,
                    unsigned int error) {
	stun_message_t response = {0};
	response.msg_class = error ? STUN_CLASS_RESP_ERROR : STUN_CLASS_RESP_SUCCESS;
	response.msg_method = STUN_METHOD_BINDING;
	response.error_code = error;
	memcpy(response.transaction_id, request->transaction_id, STUN_TRANSACTION_ID_SIZE);
	if (!error)
		response.mapped = *source;
	unsigned char data[2048];
	int size = _juice_stun_write(data, sizeof(data), &response, error ? NULL : test_password);
	assert(size > 0);
	assert(sendto(fd, data, size, 0, (const struct sockaddr *)&source->addr, source->len) == size);
}

// A peer answering each check with a success and then a 401 must not lose the connection
int main(void) {
	juice_set_log_level(JUICE_LOG_LEVEL_WARN);
	uint16_t peer_port;
	int peer = test_socket(&peer_port);

	juice_config_t config = {0};
	config.concurrency_mode = JUICE_CONCURRENCY_MODE_POLL;
	config.bind_address = "127.0.0.1";
	config.cb_state_changed = state_changed;
	juice_agent_t *agent = juice_create(&config);
	assert(agent);

	char description[JUICE_MAX_SDP_STRING_LEN];
	assert(juice_get_local_description(agent, description, sizeof(description)) == 0); // controlling
	snprintf(description, sizeof(description),
	         "a=ice-ufrag:peer\r\na=ice-pwd:%s\r\n"
	         "a=candidate:1 1 UDP 123 127.0.0.1 %u typ host\r\na=end-of-candidates\r\n",
	         test_password, (unsigned int)peer_port);
	assert(juice_set_remote_description(agent, description) == 0);
	assert(juice_gather_candidates(agent) == 0);

	int checks = 0;
	for (int i = 0; i < 40 && !atomic_load(&failed); ++i) {
		struct pollfd pfd = {.fd = peer, .events = POLLIN};
		assert(poll(&pfd, 1, 50) >= 0);
		if (!(pfd.revents & POLLIN))
			continue;
		unsigned char data[2048];
		addr_record_t source = {.len = sizeof(source.addr), .socktype = SOCK_DGRAM};
		ssize_t size = recvfrom(peer, data, sizeof(data), 0, (struct sockaddr *)&source.addr, &source.len);
		assert(size > 0);
		stun_message_t request = {0};
		assert(_juice_stun_read(data, size, &request) > 0);
		if (request.msg_class != STUN_CLASS_REQUEST)
			continue;
		respond(peer, &request, &source, 0);
		usleep(20000); // the agent settles on the success before the 401 arrives
		respond(peer, &request, &source, 401);
		++checks;
	}

	assert(checks > 0);
	assert(!atomic_load(&failed));
	assert(juice_get_state(agent) == JUICE_STATE_COMPLETED);
	juice_destroy(agent);
	close(peer);
	puts("Unauthorized check responses next to a success leave the pair connected PASS");
	return 0;
}
