#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <unistd.h>

#include "libtinybuf.h"
#include "libtinyrpc.h"

#include "freebsd-queue.h"

#define LTINY_EV_RPC_MARKER_REQ "TINY_RPC_R"
#define LTINY_EV_RPC_MARKER_ANS "TINY_RPC_A"


struct ltiny_ev_rpc_req {
	const char *name;
	rpc_req_cb call;
	void (*free_cb)(void *ptr);
	LIST_ENTRY(ltiny_ev_rpc_req) rpc_reqs;
};

struct ltiny_ev_rpc_ans {
	const char *name;
	rpc_ans_cb call;
	LIST_ENTRY(ltiny_ev_rpc_ans) rpc_ans;
};

struct ltiny_ev_rpc_server {
	LIST_HEAD(rpc_reqs_list, ltiny_ev_rpc_req) rpc_reqs;
	LIST_HEAD(rpc_ans_list, ltiny_ev_rpc_ans) rpc_ans;
};

struct ltiny_ev_rpc_server *ltiny_ev_new_rpc_server()
{
	return calloc(1, sizeof(struct ltiny_ev_rpc_server));
}

void ltiny_ev_rpc_server_register_req(struct ltiny_ev_rpc_server *s, const char *name, rpc_req_cb call, void (*free_cb)(void *ptr))
{
	if (!s || !name)
		return;

	struct ltiny_ev_rpc_req *c = calloc(1, sizeof(*c));
	if (!c)
		return;

	c->name = name;
	c->call = call;
	c->free_cb = free_cb;

	LIST_INSERT_HEAD(&s->rpc_reqs, c, rpc_reqs);
}

void ltiny_ev_rpc_server_register_ans(struct ltiny_ev_rpc_server *s, const char *name, rpc_ans_cb call)
{
	if (!s || !name)
		return;

	struct ltiny_ev_rpc_ans *c = calloc(1, sizeof(*c));
	if (!c)
		return;

	c->name = name;
	c->call = call;

	LIST_INSERT_HEAD(&s->rpc_ans, c, rpc_ans);
}

void ltiny_ev_rpc_server_free(struct ltiny_ev_rpc_server *s)
{
	if (!s)
		return;

	struct ltiny_ev_rpc_req *r, *nr;
	LIST_FOREACH_SAFE(r, &s->rpc_reqs, rpc_reqs, nr)
		free(r);

	struct ltiny_ev_rpc_ans *a, *na;
	LIST_FOREACH_SAFE(a, &s->rpc_ans, rpc_ans, na)
		free(a);
	free(s);
}

struct ltiny_ev_rpc_receiver {
	struct ltiny_ev_rpc_server *server;
	ltiny_ev_buf_close_cb close_cb;
	void *user_data;

	enum {
		LT_EV_RPC_IDLE,
		LT_EV_RPC_MARKER,
		LT_EV_RPC_COMMAND,
		LT_EV_RPC_DATA_SIZE,
		LT_EV_RPC_DATA,
		LT_EV_RPC_EXEC
	} state;

	enum ltiny_ev_rpc_type type;

	uint32_t bytes_before_data;
	size_t data_size;
	struct ltiny_ev_rpc_req *rpc_req;
	struct ltiny_ev_rpc_ans *rpc_ans;
	char *data;
};

static struct ltiny_ev_rpc_receiver *ltiny_ev_new_rpc_receiver(struct ltiny_ev_rpc_server *server)
{
	if (!server)
		return NULL;

	struct ltiny_ev_rpc_receiver *rpc_rx;
	rpc_rx = calloc(1, sizeof(struct ltiny_ev_rpc_receiver));
	if (!rpc_rx)
		return NULL;

	rpc_rx->server = server;
	return rpc_rx;
}


static void ltiny_ev_rpc_close_cb(struct ltiny_ev_ctx *ctx, struct ltiny_ev_buf *b)
{
	if (!ctx || !b)
		return;

	struct ltiny_ev_rpc_receiver *rpc = ltiny_ev_buf_get_user_data(b);
	if (rpc && rpc->close_cb)
		rpc->close_cb(ctx, b);
	free(rpc);
}

int ltiny_ev_rpc_send_msg(struct ltiny_ev_ctx *ctx, struct ltiny_ev_buf *ev_buf, enum ltiny_ev_rpc_type type, const char *call, const void *data, size_t data_size)
{
	if (!ctx || !ev_buf)
		return -1;

	if (type == LT_EV_RPC_TYPE_REQ)
		ltiny_ev_buf_printf(ctx, ev_buf, LTINY_EV_RPC_MARKER_REQ "\n");
	else if (type == LT_EV_RPC_TYPE_ANS)
		ltiny_ev_buf_printf(ctx, ev_buf, LTINY_EV_RPC_MARKER_ANS "\n");
	ltiny_ev_buf_printf(ctx, ev_buf, "%s\n", call);

	if (data_size > 0) {
		ltiny_ev_buf_printf(ctx, ev_buf, "%zu\n", data_size);
		ltiny_ev_buf_send(ctx, ev_buf, data, data_size);
	} else {
		ltiny_ev_buf_printf(ctx, ev_buf, "0\n");
	}

	return 0;
}

static void ltiny_ev_rpc_read_cb(struct ltiny_ev_ctx *ctx, struct ltiny_ev_buf *ev_buf, void *buf, size_t count)
{
	if (!ctx || !ev_buf)
		return;

	/*
	 * Returning from this function without reaching the lines after the 'switch'
	 * will keep the machine state as it is, so when new data arrives and is appended to the buffer,
	 * this function will keep processing the RPC call.
	 *
	 * If instead of 'return' we just 'break', then we will be resetting the machine state
	 * and so this function will be ready to process a whole new messages.
	 *
	 * So, if we can't process the current message because there isn't enough data, we must simply
	 * return. But if we can't process the current message because we expected something different
	 * that what we've got, we must discard all data processed until now and reset the machine state
	 */

	struct ltiny_ev_rpc_receiver *r = ltiny_ev_buf_get_user_data(ev_buf);

	char *line = NULL;
	size_t length;

	while (count) {
		switch (r->state) {
		case LT_EV_RPC_IDLE:
			line = ltiny_ev_buf_consume_line(ctx, ev_buf, &length);
			if (!line)
				return;

			r->bytes_before_data += length + 1; /* + \0 */
			count -= length + 1;
			
			if (!strcmp(line, LTINY_EV_RPC_MARKER_REQ)) {
				r->state = LT_EV_RPC_MARKER;
				r->type = LT_EV_RPC_TYPE_REQ;
			} else if (!strcmp(line, LTINY_EV_RPC_MARKER_ANS)) {
				r->state = LT_EV_RPC_MARKER;
				r->type = LT_EV_RPC_TYPE_ANS;
			} else { // Error
				break;
			}
			/* Fallthrough */

		case LT_EV_RPC_MARKER:
			line = ltiny_ev_buf_consume_line(ctx, ev_buf, &length);
			if (!line)
				return;

			r->bytes_before_data += length + 1; /* + \0 */
			count -= length + 1;
				
			r->state = LT_EV_RPC_COMMAND;

			if (r->type == LT_EV_RPC_TYPE_REQ) {
				struct ltiny_ev_rpc_req *rpc_req;
				LIST_FOREACH(rpc_req, &r->server->rpc_reqs, rpc_reqs) {
					if(!strcmp(rpc_req->name, line)) {
						r->rpc_req = rpc_req;
					}
				}
			} else if (r->type == LT_EV_RPC_TYPE_ANS) {
				struct ltiny_ev_rpc_ans *rpc_ans;
				LIST_FOREACH(rpc_ans, &r->server->rpc_ans, rpc_ans) {
					if(!strcmp(rpc_ans->name, line)) {
						r->rpc_ans = rpc_ans;
					}
				}
			}

			if (!r->rpc_req && !r->rpc_ans)
				break;

			/* Fallthrough */

		case LT_EV_RPC_COMMAND:
			line = ltiny_ev_buf_consume_line(ctx, ev_buf, &length);
			if (!line)
				return;
					
			r->bytes_before_data += length + 1; /* + \0 */
			count -= length + 1;

			r->data_size = strtoul(line, NULL, 10);
			if (r->data_size == ULONG_MAX && errno == ERANGE)
				break;
			r->state = LT_EV_RPC_DATA_SIZE;
			/* Fallthrough */

		case LT_EV_RPC_DATA_SIZE:
			if (r->data_size) {
				if (count < r->data_size)
					return;

				count -= r->data_size;
					
				r->data = ltiny_ev_buf_consume(ctx, ev_buf, &r->data_size);
				r->state = LT_EV_RPC_EXEC;
			}
			/* Fallthrough */

		case LT_EV_RPC_EXEC:
			if (r->type == LT_EV_RPC_TYPE_REQ) {
				struct ltiny_ev_rpc_req *rpc_req = r->rpc_req;
				if (rpc_req && rpc_req->call) {
					void *response = NULL;
					ssize_t response_size = 0;

					response_size = rpc_req->call(ctx, ev_buf, r->data, r->data_size, &response);
					ltiny_ev_rpc_send_msg(ctx, ev_buf, LT_EV_RPC_TYPE_ANS, rpc_req->name, response, response_size);
					if (rpc_req->free_cb)
						rpc_req->free_cb(response);
				}
			} else if (r->type == LT_EV_RPC_TYPE_ANS) {
				struct ltiny_ev_rpc_ans *rpc_ans = r->rpc_ans;
				if (rpc_ans && rpc_ans->call)
					rpc_ans->call(ctx, ev_buf, r->data, r->data_size);
			}
			break;
		}

		r->rpc_req = NULL;
		r->rpc_ans = NULL;
		r->state = LT_EV_RPC_IDLE;
		r->bytes_before_data = 0;
		r->data_size = 0;
		r->data = NULL;
	}
}

struct ltiny_ev_buf *ltiny_ev_new_rpc_event(struct ltiny_ev_ctx *ctx, struct ltiny_ev_rpc_server *server, int fd, ltiny_ev_buf_close_cb close_cb, ltiny_ev_buf_error_cb error_cb, void *user_data)
{
	if (!ctx || !server)
		return NULL;

	struct ltiny_ev_rpc_receiver *rpc = ltiny_ev_new_rpc_receiver(server);
	if (!rpc)
		return NULL;

	rpc->user_data = user_data;
	rpc->close_cb = close_cb;

	return ltiny_ev_buf_new(ctx, fd, ltiny_ev_rpc_read_cb, NULL, ltiny_ev_rpc_close_cb, error_cb, rpc);
}

struct ltiny_ev_rpc_data_length {
	void *response;
	size_t response_size;
};

struct ltiny_ev_rpc_sync_status {
	int timeout;   /* 0 while in flight, else the errno of the recorded failure */
	int answered;  /* the expected answer arrived before any failure */
	int finished;  /* ltiny_ev_loop() returned; teardown callbacks must not record failures */
};

static void ltiny_ev_rpc_sync_ans_cb(struct ltiny_ev_ctx *ctx, struct ltiny_ev_buf *ev_buf, void *request, size_t request_size)
{
	if (!ctx || !ev_buf)
		return;

	struct ltiny_ev_rpc_data_length *dl = ltiny_ev_get_ctx_user_data(ctx);
	struct ltiny_ev_rpc_sync_status *st = ltiny_ev_rpc_get_user_data(ev_buf);

	if (st)
		st->answered = 1;

	if (dl) {
		dl->response = malloc(request_size);
		if (dl->response && request)
			memcpy(dl->response, request, request_size);
		dl->response_size = request_size;
	}

	ltiny_ev_exit_loop(ctx);
}

/* Runs in-loop on a peer close and once more during ltiny_ev_ctx_del()
 * teardown; 'finished' keeps the teardown invocation from recording a
 * spurious failure. */
static void ltiny_ev_rpc_sync_msg_close_cb(struct ltiny_ev_ctx *ctx, struct ltiny_ev_buf *ev_buf)
{
	if (!ctx || !ev_buf)
		return;

	struct ltiny_ev_rpc_sync_status *st = ltiny_ev_rpc_get_user_data(ev_buf);

	if (st && !st->finished && !st->answered && !st->timeout)
		st->timeout = ECONNRESET;

	ltiny_ev_exit_loop(ctx);
}

static void ltiny_ev_rpc_sync_msg_error_cb(struct ltiny_ev_ctx *ctx, struct ltiny_ev_buf *ev_buf)
{
	if (!ctx || !ev_buf)
		return;

	struct ltiny_ev_rpc_sync_status *st = ltiny_ev_rpc_get_user_data(ev_buf);

	if (st && !st->finished && !st->answered && !st->timeout)
		st->timeout = EIO;

	ltiny_ev_exit_loop(ctx);
}

/* Timerfd read-timeout callback: 'ev' is the timerfd event whose user_data
 * is the parent (buffer) event, whose user_data is the ltiny_ev_buf. */
static void ltiny_ev_rpc_sync_msg_timeout_cb(struct ltiny_ev_ctx *ctx, struct ltiny_ev *ev, uint32_t triggered_events)
{
	uint64_t tmp;
	(void)triggered_events;

	if (ev)
		read(ltiny_ev_get_fd(ev), &tmp, sizeof(tmp));

	struct ltiny_ev *parent = ev ? ltiny_ev_get_user_data(ev) : NULL;
	struct ltiny_ev_buf *ev_buf = parent ? ltiny_ev_get_user_data(parent) : NULL;
	struct ltiny_ev_rpc_sync_status *st = ev_buf ? ltiny_ev_rpc_get_user_data(ev_buf) : NULL;

	if (st && !st->answered)
		st->timeout = ETIMEDOUT;

	ltiny_ev_exit_loop(ctx);
}

int ltiny_ev_rpc_sync_msg(int fd, const char *call, void *data, size_t data_size, void **response, size_t *response_size, int timeout_ms)
{
	if (!call)
		return -1;

	struct ltiny_ev_rpc_data_length dl = { 0 };
	struct ltiny_ev_rpc_sync_status st = { 0 };
	int ret = -1;

	struct ltiny_ev_rpc_server *server = ltiny_ev_new_rpc_server();
	ltiny_ev_rpc_server_register_ans(server, call, ltiny_ev_rpc_sync_ans_cb);

	struct ltiny_ev_ctx *ctx;
	if (response)
		ctx = ltiny_ev_ctx_new(&dl);
	else
		ctx = ltiny_ev_ctx_new(NULL);

	struct ltiny_ev_buf *ev_buf = ltiny_ev_new_rpc_event(ctx, server, fd, ltiny_ev_rpc_sync_msg_close_cb, ltiny_ev_rpc_sync_msg_error_cb, &st);
	if (!ev_buf) {
		if (response)
			*response = NULL;
		if (response_size)
			*response_size = 0;
		goto out;
	}

	ltiny_ev_buf_set_timeout(ctx, ev_buf, ltiny_ev_rpc_sync_msg_timeout_cb, NULL, timeout_ms, 0);

	ltiny_ev_rpc_send_msg(ctx, ev_buf, LT_EV_RPC_TYPE_REQ, (const char *)call, data, data_size);
	/* This will make the event loop exit AFTER the first event, which
	 * shall be the 'send', and so we don't wait to read anything as the
	 * user doesn't care about the response */
	if (!response)
		ltiny_ev_exit_loop(ctx);

	ltiny_ev_loop(ctx);
	st.finished = 1;

	if (response)
		*response = dl.response;

	if (response_size)
		*response_size = dl.response_size;

	ret = -st.timeout;

out:
	ltiny_ev_ctx_del(ctx);
	ltiny_ev_rpc_server_free(server);

	return ret;
}

void *ltiny_ev_rpc_get_user_data(struct ltiny_ev_buf *ev_buf)
{
	if (!ev_buf)
		return NULL;

	struct ltiny_ev_rpc_receiver *rpc = ltiny_ev_buf_get_user_data(ev_buf);
	return rpc->user_data;

}
