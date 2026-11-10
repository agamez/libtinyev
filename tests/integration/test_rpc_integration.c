#define _GNU_SOURCE
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <stdatomic.h>
#include <errno.h>
#include <pthread.h>
#include <sys/time.h>
#include <cmocka.h>

#include "libtinyev.h"
#include "libtinybuf.h"
#include "libtinyrpc.h"
#include "libtinyhelpers.h"

/* ── Test helpers ────────────────────────────────────────────── */

static atomic_int req_cb_count = 0;
static atomic_int ans_cb_count = 0;
static char last_request_data[4096];
static size_t last_request_size = 0;
static char last_response_data[4096];
static size_t last_response_size = 0;

static ssize_t echo_req_handler(struct ltiny_ev_ctx *ctx, struct ltiny_ev_buf *ev_buf,
                                 void *data, size_t data_size, void **response)
{
    (void)ctx;
    (void)ev_buf;
    last_request_size = data_size;
    if (data_size < sizeof(last_request_data) && data) {
        memcpy(last_request_data, data, data_size);
    }
    /* Echo back: reuse the request buffer */
    *response = data;
    return (ssize_t)data_size;
}

static void free_echo_response(void *ptr)
{
    /* Response data is owned by the RPC receiver buffer, not allocated by handler.
     * Do NOT free it — the library manages the buffer lifetime. */
    (void)ptr;
}

static void echo_ans_handler(struct ltiny_ev_ctx *ctx, struct ltiny_ev_buf *ev_buf,
                              void *data, size_t data_size)
{
    (void)ctx;
    (void)ev_buf;
    atomic_fetch_add(&ans_cb_count, 1);
    last_response_size = data_size;
    if (data_size < sizeof(last_response_data) && data) {
        memcpy(last_response_data, data, data_size);
    }
}

static void close_cb_noop(struct ltiny_ev_ctx *ctx, struct ltiny_ev_buf *ev_buf)
{
    (void)ctx;
    (void)ev_buf;
}

static void notify_read_cb(struct ltiny_ev_ctx *ctx, struct ltiny_ev_buf *ev_buf,
                           void *data, size_t count)
{
    (void)ctx;
    (void)ev_buf;
    (void)data;
    (void)count;
}

static void close_pipe(int fd_read, int fd_write)
{
    close(fd_read);
    close(fd_write);
}

/* Large data request handler — writes into last_request_size */
static ssize_t large_req_handler(struct ltiny_ev_ctx *ctx, struct ltiny_ev_buf *ev_buf,
                                  void *data, size_t data_size, void **response)
{
    (void)ctx;
    (void)ev_buf;
    atomic_fetch_add(&req_cb_count, 1);
    last_request_size = data_size;
    *response = NULL;
    return 0;
}

/* Large data answer handler — stores size and flags */
static atomic_int large_ans_seen = 0;
static size_t large_ans_received_size = 0;

static void large_ans_handler(struct ltiny_ev_ctx *ctx, struct ltiny_ev_buf *ev_buf,
                               void *data, size_t data_size)
{
    (void)ctx;
    (void)ev_buf;
    (void)data;
    atomic_fetch_add(&ans_cb_count, 1);
    large_ans_seen = 1;
    large_ans_received_size = data_size;
}

/* Request handler for the split-frame regression test */
static ssize_t split_req_handler(struct ltiny_ev_ctx *ctx, struct ltiny_ev_buf *ev_buf,
                                 void *data, size_t data_size, void **response)
{
    (void)ctx;
    (void)ev_buf;
    atomic_fetch_add(&req_cb_count, 1);
    last_request_size = data_size;
    if (data && data_size <= sizeof(last_request_data))
        memcpy(last_request_data, data, data_size);
    *response = NULL;
    return 0;
}

static void test_large_request_cleanup(void)
{
    atomic_store(&req_cb_count, 0);
    atomic_store(&ans_cb_count, 0);
    last_request_size = 0;
}

static int create_unix_pair(char *path, size_t path_size)
{
    int fds[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) < 0)
        return -1;

    snprintf(path, path_size, "/tmp/test_rpc_%d_%d", fds[0], (int)getpid());

    /* We use the socketpair directly, but the path is for cleanup */
    unlink(path);

    return fds[0]; /* return one end, caller owns both */
}

static int create_tcp_pair(int *client_fd)
{
    /* Create a temporary TCP listener on a random port */
    struct ltiny_ev_ctx *dummy_ctx = ltiny_ev_ctx_new(NULL);
    if (!dummy_ctx) return -1;

    /* Use port 0 to let the OS assign a free port */
    int listen_fd = ltiny_listen_tcp(0);
    if (listen_fd < 0) {
        ltiny_ev_ctx_del(dummy_ctx);
        return -1;
    }

    /* Get the actual port */
    struct sockaddr_in addr;
    socklen_t addr_len = sizeof(addr);
    if (getsockname(listen_fd, (struct sockaddr*)&addr, &addr_len) < 0) {
        close(listen_fd);
        ltiny_ev_ctx_del(dummy_ctx);
        return -1;
    }

    int port = ntohs(addr.sin_port);

    /* Connect from client side */
    *client_fd = ltiny_connect_tcp("127.0.0.1", port);
    if (*client_fd < 0) {
        close(listen_fd);
        ltiny_ev_ctx_del(dummy_ctx);
        return -1;
    }

    /* Accept on server side */
    struct sockaddr sa;
    socklen_t slen = sizeof(sa);
    int server_fd = accept4(listen_fd, &sa, &slen, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (server_fd < 0) {
        close(*client_fd);
        close(listen_fd);
        ltiny_ev_ctx_del(dummy_ctx);
        return -1;
    }

    ltiny_ev_ctx_del(dummy_ctx);
    close(listen_fd);

    return server_fd;
}

/* Peer used by the sync_msg tests: consumes a whole "sync" request frame and
 * then either answers it with a raw RPC answer frame or closes its end. */
struct sync_msg_peer {
    int fd;
    const char *answer;
    size_t answer_size;
    int close_after_request;
    int answered;
};

static int read_full(int fd, char *buf, size_t size)
{
    size_t got = 0;

    while (got < size) {
        ssize_t r = read(fd, buf + got, size - got);
        if (r <= 0)
            return -1;
        got += (size_t)r;
    }

    return 0;
}

/* Keeps the peer thread from blocking forever if the frame ever changes */
static void set_recv_timeout(int fd, int ms)
{
    struct timeval tv = {
        .tv_sec = ms / 1000,
        .tv_usec = (ms % 1000) * 1000,
    };

    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
}

/* No CMocka asserts here: they must not longjmp out of a non-main thread. */
static void *sync_msg_peer_thread(void *arg)
{
    struct sync_msg_peer *peer = arg;
    const size_t request_size = 5; /* "hello" */
    char header[128];
    char request[8];
    int n = snprintf(header, sizeof(header), "TINY_RPC_R\nsync\n%zu\n", request_size);

    if (n <= 0 || (size_t)n >= sizeof(header))
        return NULL;

    if (read_full(peer->fd, header, (size_t)n) < 0)
        return NULL;

    if (read_full(peer->fd, request, request_size) < 0)
        return NULL;

    if (peer->close_after_request) {
        close(peer->fd);
        peer->fd = -1;
        return NULL;
    }

    char answer[128];
    n = snprintf(answer, sizeof(answer), "TINY_RPC_A\nsync\n%zu\n", peer->answer_size);
    if (n <= 0 || (size_t)n >= sizeof(answer))
        return NULL;

    if (write(peer->fd, answer, (size_t)n) != n)
        return NULL;

    if (write(peer->fd, peer->answer, peer->answer_size) != (ssize_t)peer->answer_size)
        return NULL;

    peer->answered = 1;

    return NULL;
}

/* ── Tests ───────────────────────────────────────────────────── */

/* Forward declarations for large data handlers (defined later) */
static ssize_t large_req_handler(struct ltiny_ev_ctx *ctx, struct ltiny_ev_buf *ev_buf,
                                  void *data, size_t data_size, void **response);
static void large_ans_handler(struct ltiny_ev_ctx *ctx, struct ltiny_ev_buf *ev_buf,
                               void *data, size_t data_size);
static void test_large_request_cleanup(void);

/* RPC server: creation and free */
static void test_rpc_server_creation(void **state)
{
    (void)state;
    struct ltiny_ev_rpc_server *server = ltiny_ev_new_rpc_server();
    assert_non_null(server);

    ltiny_ev_rpc_server_free(server);
}

/* RPC server: NULL free is safe */
static void test_rpc_server_free_null(void **state)
{
    (void)state;
    ltiny_ev_rpc_server_free(NULL);
}

/* RPC server: register request with NULL server */
static void test_rpc_register_null_server(void **state)
{
    (void)state;
    ltiny_ev_rpc_server_register_req(NULL, "test", NULL, NULL);
}

/* RPC server: register request with NULL name */
static void test_rpc_register_null_name(void **state)
{
    (void)state;
    struct ltiny_ev_rpc_server *server = ltiny_ev_new_rpc_server();
    assert_non_null(server);

    ltiny_ev_rpc_server_register_req(server, NULL, NULL, NULL);

    ltiny_ev_rpc_server_free(server);
}

/* Integration: RPC request/response echo via socketpair */
static void test_rpc_echo_request_response(void **state)
{
    (void)state;
    int fds[2];
    assert_int_equal(socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);

    atomic_store(&req_cb_count, 0);
    atomic_store(&ans_cb_count, 0);

    struct ltiny_ev_ctx *ctx = ltiny_ev_ctx_new(NULL);
    assert_non_null(ctx);

    struct ltiny_ev_rpc_server *server = ltiny_ev_new_rpc_server();
    assert_non_null(server);

    /* Simple handler that just counts invocations */
    ssize_t count_handler(struct ltiny_ev_ctx *c, struct ltiny_ev_buf *b,
                          void *data, size_t data_size, void **response)
    {
        (void)c;
        (void)b;
        (void)data;
        (void)data_size;
        (void)response;
        atomic_fetch_add(&req_cb_count, 1);
        return 0; /* no response */
    }

    ltiny_ev_rpc_server_register_req(server, "echo", count_handler, NULL);

    ltiny_ev_new_rpc_event(ctx, server, fds[0], close_cb_noop, NULL, NULL);

    /* Prepare request data */
    const char *request = "hello rpc";
    size_t req_size = strlen(request);

    /* Send request from client side */
    char marker_buf[128];
    int n = snprintf(marker_buf, sizeof(marker_buf),
                     "TINY_RPC_R\necho\n%zu\n", req_size);
    write(fds[1], marker_buf, n);
    write(fds[1], request, req_size);

    /* Process server-side */
    int iter = 0;
    while (atomic_load(&req_cb_count) == 0 && iter < 100) {
        ltiny_ev_next_event(ctx);
        usleep(5000);
        iter++;
    }

    /* Check request was received */
    assert_int_equal(atomic_load(&req_cb_count), 1);

    ltiny_ev_ctx_del(ctx);
    ltiny_ev_rpc_server_free(server);
    close(fds[0]);
    close(fds[1]);
}

/* Integration: RPC answer handling */
static void test_rpc_answer_handling(void **state)
{
    (void)state;
    int fds[2];
    assert_int_equal(socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);

    atomic_store(&ans_cb_count, 0);

    struct ltiny_ev_ctx *ctx = ltiny_ev_ctx_new(NULL);
    assert_non_null(ctx);

    struct ltiny_ev_rpc_server *server = ltiny_ev_new_rpc_server();
    assert_non_null(server);

    ltiny_ev_rpc_server_register_ans(server, "answer", echo_ans_handler);

    ltiny_ev_new_rpc_event(ctx, server, fds[0], close_cb_noop, NULL, NULL);

    /* Send an answer from client */
    const char *ans_data = "answer payload";
    size_t ans_size = strlen(ans_data);

    char marker_buf[128];
    int n = snprintf(marker_buf, sizeof(marker_buf),
                     "TINY_RPC_A\nanswer\n%zu\n", ans_size);
    write(fds[1], marker_buf, n);
    write(fds[1], ans_data, ans_size);

    /* Poll until answer callback fires */
    int iter = 0;
    while (atomic_load(&ans_cb_count) == 0 && iter < 100) {
        ltiny_ev_next_event(ctx);
        usleep(5000);
        iter++;
    }

    assert_int_equal(atomic_load(&ans_cb_count), 1);
    assert_int_equal(last_response_size, ans_size);
    assert_memory_equal(last_response_data, ans_data, ans_size);

    ltiny_ev_ctx_del(ctx);
    ltiny_ev_rpc_server_free(server);
    close(fds[0]);
    close(fds[1]);
}

/* Integration: RPC sync message — full roundtrip via TCP */
/* Note: Removed — complex TCP setup with fork() handled in helpers tests */

/* Integration: RPC sync message — NULL call returns error */
static void test_rpc_sync_msg_null_call(void **state)
{
    (void)state;
    int fds[2];
    assert_int_equal(socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);

    int ret = ltiny_ev_rpc_sync_msg(fds[0], NULL, NULL, 0, NULL, NULL, 0);
    assert_int_equal(ret, -1);

    close(fds[0]);
    close(fds[1]);
}

/* Integration: RPC sync message — timeout
 *
 * The peer stays open but never answers, so the only way out of the loop is
 * the read timeout: ltiny_ev_rpc_sync_msg() must report -ETIMEDOUT instead
 * of silently succeeding with an empty answer. */
static void test_rpc_sync_msg_timeout(void **state)
{
    (void)state;
    int fds[2];
    assert_int_equal(socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);

    /* Deliberately poisoned outputs: a failure must reset them */
    void *response = (void *)(intptr_t)0x1;
    size_t resp_size = 42;

    /* 300ms is enough for the timerfd to fire reliably and keeps the test
     * prompt */
    int ret = ltiny_ev_rpc_sync_msg(fds[0], "noanswer", NULL, 0,
                                    &response, &resp_size, 300);

    assert_int_equal(ret, -ETIMEDOUT);
    assert_null(response);
    assert_int_equal(resp_size, 0);

    close(fds[0]);
    close(fds[1]);
}

/* Integration: RPC sync message — successful roundtrip
 *
 * A peer thread consumes the request and answers it, so the call must
 * return 0 with the answer payload and size. */
static void test_rpc_sync_msg_success(void **state)
{
    (void)state;
    int fds[2];
    assert_int_equal(socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);

    struct sync_msg_peer peer = {
        .fd = fds[1],
        .answer = "hello",
        .answer_size = 5,
        .close_after_request = 0,
        .answered = 0,
    };

    set_recv_timeout(peer.fd, 2000);

    pthread_t thread;
    assert_int_equal(pthread_create(&thread, NULL, sync_msg_peer_thread, &peer), 0);

    void *response = NULL;
    size_t response_size = 0;
    int ret = ltiny_ev_rpc_sync_msg(fds[0], "sync", (void *)"hello", 5,
                                    &response, &response_size, 2000);

    pthread_join(thread, NULL);

    assert_true(peer.answered);
    assert_int_equal(ret, 0);
    assert_int_equal(response_size, 5);
    assert_non_null(response);
    assert_memory_equal(response, "hello", 5);

    free(response);
    close(fds[0]);
    close(peer.fd);
}

/* Integration: RPC sync message — peer closes before answering
 *
 * The peer consumes the request and then closes its end, which must surface
 * as -ECONNRESET (in-loop close event, not a teardown artefact). */
static void test_rpc_sync_msg_peer_close(void **state)
{
    (void)state;
    int fds[2];
    assert_int_equal(socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);

    struct sync_msg_peer peer = {
        .fd = fds[1],
        .answer = NULL,
        .answer_size = 0,
        .close_after_request = 1,
        .answered = 0,
    };

    set_recv_timeout(peer.fd, 2000);

    pthread_t thread;
    assert_int_equal(pthread_create(&thread, NULL, sync_msg_peer_thread, &peer), 0);

    void *response = (void *)(intptr_t)0x1;
    size_t response_size = 42;
    int ret = ltiny_ev_rpc_sync_msg(fds[0], "sync", (void *)"hello", 5,
                                    &response, &response_size, 2000);

    pthread_join(thread, NULL);

    assert_null(response);
    assert_int_equal(response_size, 0);
    assert_int_equal(ret, -ECONNRESET);

    close(fds[0]);
    close(peer.fd);
}

/* Integration: RPC sync message — fire and forget (response == NULL)
 *
 * No answer is expected, so the call must return 0 as soon as the request has
 * been handed over. */
static void test_rpc_sync_msg_fire_and_forget(void **state)
{
    (void)state;
    int fds[2];
    assert_int_equal(socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);

    int ret = ltiny_ev_rpc_sync_msg(fds[0], "noanswer", NULL, 0, NULL, NULL, 300);
    assert_int_equal(ret, 0);

    close(fds[0]);
    close(fds[1]);
}

/* Integration: RPC send message format */
static void test_rpc_send_msg_format(void **state)
{
    (void)state;
    int pipefd[2];
    assert_int_equal(pipe(pipefd), 0);

    struct ltiny_ev_ctx *ctx = ltiny_ev_ctx_new(NULL);
    assert_non_null(ctx);

    struct ltiny_ev_buf *buf = ltiny_ev_buf_new(
        ctx, pipefd[0], NULL, NULL, NULL, NULL, NULL
    );
    assert_non_null(buf);

    const char *call_name = "my_call";
    const char *payload = "payload data";
    size_t payload_size = strlen(payload);

    int ret = ltiny_ev_rpc_send_msg(ctx, buf, LT_EV_RPC_TYPE_REQ, call_name, payload, payload_size);
    assert_int_equal(ret, 0);

    /* Drain pipe to avoid blocking */
    char dummy[1024];
    while (1) {
        ssize_t r = read(pipefd[0], dummy, sizeof(dummy));
        if (r <= 0) break;
    }

    ltiny_ev_ctx_del(ctx);
    close_pipe(pipefd[0], pipefd[1]);
}

/* Integration: RPC send message — NULL inputs */
static void test_rpc_send_msg_null(void **state)
{
    (void)state;
    int ret = ltiny_ev_rpc_send_msg(NULL, NULL, 0, NULL, NULL, 0);
    assert_int_equal(ret, -1);
}

/* Integration: RPC user data passthrough */
static void test_rpc_user_data_passthrough(void **state)
{
    (void)state;
    int fds[2];
    assert_int_equal(socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);

    struct ltiny_ev_ctx *ctx = ltiny_ev_ctx_new(NULL);
    assert_non_null(ctx);

    struct ltiny_ev_rpc_server *server = ltiny_ev_new_rpc_server();
    assert_non_null(server);

    int user_val = 42;
    struct ltiny_ev_buf *rpc_buf = ltiny_ev_new_rpc_event(
        ctx, server, fds[0], close_cb_noop, NULL, &user_val
    );
    assert_non_null(rpc_buf);

    void *recovered = ltiny_ev_rpc_get_user_data(rpc_buf);
    assert_int_equal((intptr_t)recovered, (intptr_t)&user_val);

    ltiny_ev_ctx_del(ctx);
    ltiny_ev_rpc_server_free(server);
    close(fds[0]);
    close(fds[1]);
}

/* Integration: RPC with custom request handler (non-echo) */
static void test_rpc_custom_handler(void **state)
{
    (void)state;
    int fds[2];
    assert_int_equal(socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);

    struct ltiny_ev_ctx *ctx = ltiny_ev_ctx_new(NULL);
    assert_non_null(ctx);

    struct ltiny_ev_rpc_server *server = ltiny_ev_new_rpc_server();
    assert_non_null(server);

    /* Handler that doubles the data */
    ssize_t double_handler(struct ltiny_ev_ctx *c, struct ltiny_ev_buf *b,
                           void *data, size_t data_size, void **response)
    {
        (void)c;
        (void)b;
        *response = malloc(data_size * 2);
        if (*response) {
            memcpy(*response, data, data_size);
            memcpy((char*)*response + data_size, data, data_size);
        }
        return (ssize_t)(data_size * 2);
    }

    ltiny_ev_rpc_server_register_req(server, "double", double_handler, NULL);

    ltiny_ev_new_rpc_event(ctx, server, fds[0], close_cb_noop, NULL, NULL);

    /* Send request */
    const char *request = "abc";
    size_t req_size = 3;

    char marker_buf[128];
    int n = snprintf(marker_buf, sizeof(marker_buf),
                     "TINY_RPC_R\ndouble\n%zu\n", req_size);
    write(fds[1], marker_buf, n);
    write(fds[1], request, req_size);

    /* Poll until processed */
    int iter = 0;
    while (iter < 100) {
        ltiny_ev_next_event(ctx);
        usleep(5000);
        iter++;
    }

    ltiny_ev_ctx_del(ctx);
    ltiny_ev_rpc_server_free(server);
    close(fds[0]);
    close(fds[1]);
}

/* Integration: RPC close callback on disconnect */
static void test_rpc_close_on_disconnect(void **state)
{
    (void)state;
    int fds[2];
    assert_int_equal(socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);

    struct ltiny_ev_ctx *ctx = ltiny_ev_ctx_new(NULL);
    assert_non_null(ctx);

    struct ltiny_ev_rpc_server *server = ltiny_ev_new_rpc_server();
    assert_non_null(server);

    /* Register a safe answer handler */
    void safe_ans_cb(struct ltiny_ev_ctx *c, struct ltiny_ev_buf *b, void *d, size_t ds)
    {
        (void)c;
        (void)b;
        (void)d;
        (void)ds;
    }

    ltiny_ev_rpc_server_register_ans(server, "test", safe_ans_cb);

    ltiny_ev_new_rpc_event(ctx, server, fds[0], close_cb_noop, NULL, NULL);

    /* Drain any events first */
    int iter = 0;
    while (iter < 10) {
        ltiny_ev_next_event(ctx);
        iter++;
    }

    /* Close client side — the server-side event will be cleaned up by the
     * auto-free mechanism (ltiny_ev_set_free_data on ev_buf->ev) */
    close(fds[1]);

    /* Give a moment for HUP to be detected, then clean up */
    iter = 0;
    while (iter < 10) {
        ltiny_ev_next_event(ctx);
        usleep(5000);
        iter++;
    }

    ltiny_ev_ctx_del(ctx);
    ltiny_ev_rpc_server_free(server);
    close(fds[0]);
}

/* Integration: RPC with zero-size data */
static void test_rpc_zero_size_data(void **state)
{
    (void)state;
    int fds[2];
    assert_int_equal(socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);

    struct ltiny_ev_ctx *ctx = ltiny_ev_ctx_new(NULL);
    assert_non_null(ctx);

    struct ltiny_ev_rpc_server *server = ltiny_ev_new_rpc_server();
    assert_non_null(server);

    /* Simple handler that just counts invocations */
    ssize_t ping_handler(struct ltiny_ev_ctx *c, struct ltiny_ev_buf *b,
                         void *data, size_t data_size, void **response)
    {
        (void)c;
        (void)b;
        (void)data;
        (void)data_size;
        (void)response;
        atomic_fetch_add(&req_cb_count, 1);
        return 0;
    }

    ltiny_ev_rpc_server_register_req(server, "ping", ping_handler, NULL);

    ltiny_ev_new_rpc_event(ctx, server, fds[0], close_cb_noop, NULL, NULL);

    /* Send request with zero data */
    char marker_buf[128];
    int n = snprintf(marker_buf, sizeof(marker_buf),
                     "TINY_RPC_R\nping\n0\n");
    write(fds[1], marker_buf, n);

    /* Poll until processed */
    int iter = 0;
    while (atomic_load(&req_cb_count) == 0 && iter < 100) {
        ltiny_ev_next_event(ctx);
        usleep(5000);
        iter++;
    }

    assert_int_equal(atomic_load(&req_cb_count), 1);

    ltiny_ev_ctx_del(ctx);
    ltiny_ev_rpc_server_free(server);
    close(fds[0]);
    close(fds[1]);
}

/* Integration: RPC request whose size line is split across two reads
 *
 * Regression test for buf_read_cb() handing the whole buffer size to the
 * RPC state machine as `count`. When a read event ends mid-frame, the
 * next event's `count` was inflated by the bytes already consumed, so the
 * size line was accepted while the payload was still incomplete and the
 * request callback received a truncated payload.
 *
 * The writes are separated by event-loop pumps, so the split is
 * deterministic and does not depend on TCP segmentation timing. */
static void test_rpc_split_size_line(void **state)
{
    (void)state;
    int client_fd;
    int server_fd = create_tcp_pair(&client_fd);
    assert_true(server_fd >= 0);

    int one = 1;
    setsockopt(client_fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    atomic_store(&req_cb_count, 0);
    last_request_size = 0;
    memset(last_request_data, 0, sizeof(last_request_data));

    struct ltiny_ev_ctx *ctx = ltiny_ev_ctx_new(NULL);
    assert_non_null(ctx);

    struct ltiny_ev_rpc_server *server = ltiny_ev_new_rpc_server();
    assert_non_null(server);

    ltiny_ev_rpc_server_register_req(server, "split", split_req_handler, NULL);
    assert_non_null(ltiny_ev_new_rpc_event(ctx, server, server_fd,
                                           close_cb_noop, NULL, NULL));

    const char *payload = "hello world";
    size_t payload_size = strlen(payload);
    assert_int_equal(payload_size, 11);

    /* First write ends right after the first digit of the "11\n" size line */
    const char *part1 = "TINY_RPC_R\nsplit\n1";
    assert_int_equal(write(client_fd, part1, strlen(part1)), (ssize_t)strlen(part1));

    /* Let the receiver consume the partial frame */
    int iter = 0;
    while (iter < 100 && ltiny_ev_next_event(ctx) == 0) {
        usleep(1000);
        iter++;
    }

    /* Complete the size line and deliver only part of the payload */
    const char *part2 = "1\nhello";
    assert_int_equal(write(client_fd, part2, strlen(part2)), (ssize_t)strlen(part2));

    iter = 0;
    while (iter < 100 && ltiny_ev_next_event(ctx) == 0) {
        usleep(1000);
        iter++;
    }

    /* Deliver the rest of the payload */
    size_t rest = payload_size - 5;
    assert_int_equal(write(client_fd, payload + 5, rest), (ssize_t)rest);

    iter = 0;
    while (atomic_load(&req_cb_count) == 0 && iter < 100) {
        ltiny_ev_next_event(ctx);
        usleep(1000);
        iter++;
    }

    assert_int_equal(atomic_load(&req_cb_count), 1);
    assert_int_equal(last_request_size, payload_size);
    assert_memory_equal(last_request_data, payload, payload_size);

    ltiny_ev_ctx_del(ctx);
    ltiny_ev_rpc_server_free(server);
    close(server_fd);
    close(client_fd);
}

/* Integration: RPC request with large data (> 64KB) via socketpair
 *
 * Send 200KB of data as an RPC request. The memstream in the recv
 * buffer handles data larger than the 64KB read buffer. Uses fork:
 * child writes payload, parent processes via event loop.
 * The RPC protocol header is written by the main thread; the payload
 * is written by a separate process to avoid pipe buffer deadlock. */
static void test_rpc_large_request(void **state)
{
    (void)state;
    int fds[2];
    assert_int_equal(socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);

    int notify[2];
    assert_int_equal(pipe(notify), 0);

    test_large_request_cleanup();

    size_t payload_size = 200000;

    struct ltiny_ev_ctx *ctx = ltiny_ev_ctx_new(NULL);
    assert_non_null(ctx);

    struct ltiny_ev_rpc_server *server = ltiny_ev_new_rpc_server();
    assert_non_null(server);

    /* Use the file-scope large_req_handler declared above */
    ltiny_ev_rpc_server_register_req(server, "big", large_req_handler, NULL);
    ltiny_ev_new_rpc_event(ctx, server, fds[0], close_cb_noop, NULL, NULL);
    ltiny_ev_buf_new(ctx, notify[0], notify_read_cb, NULL, NULL, NULL, NULL);

    /* Write RPC header from main thread (small, fits in pipe buffer) */
    char header[128];
    int n = snprintf(header, sizeof(header),
                     "TINY_RPC_R\nbig\n%zu\n", payload_size);
    fcntl(fds[1], F_SETFL, O_NONBLOCK);
    write(fds[1], header, n);

    pid_t pid = fork();
    assert_true(pid >= 0);

    if (pid == 0) {
        close(notify[0]);
        close(fds[0]);
        /* Child writes payload in chunks to avoid pipe buffer deadlock */
        char *payload = malloc(payload_size);
        memset(payload, 'L', payload_size);
        ssize_t written = 0;
        while (written < (ssize_t)payload_size) {
            size_t chunk = 65536;
            if ((size_t)(payload_size - written) < chunk)
                chunk = payload_size - written;
            ssize_t w = write(fds[1], payload + written, chunk);
            if (w <= 0) break;
            written += w;
        }
        usleep(10000); /* let parent process */
        close(fds[1]);
        char done = 1;
        write(notify[1], &done, 1);
        close(notify[1]);
        free(payload);
        _exit(0);
    }

    int notified = 0;
    while (!notified) {
        int ret = ltiny_ev_next_event(ctx);
        if (ret < 0) break;
        char dummy;
        if (read(notify[0], &dummy, 1) > 0)
            notified = 1;
    }

    assert_true(atomic_load(&req_cb_count) >= 1);
    assert_true(last_request_size == payload_size);

    int status;
    waitpid(pid, &status, 0);
    assert_true(WIFEXITED(status));

    ltiny_ev_ctx_del(ctx);
    ltiny_ev_rpc_server_free(server);
    close(fds[0]);
    close(notify[1]);
}

/* Integration: RPC answer with large data (> 64KB) via socketpair
 *
 * Send 150KB as an RPC answer. Same fork-notify pattern as the request
 * test to verify the receive memstream handles large answer payloads. */
static void test_rpc_large_answer(void **state)
{
    (void)state;
    int fds[2];
    assert_int_equal(socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);

    int notify[2];
    assert_int_equal(pipe(notify), 0);

    atomic_store(&ans_cb_count, 0);
    large_ans_seen = 0;
    large_ans_received_size = 0;

    size_t payload_size = 150000;

    struct ltiny_ev_ctx *ctx = ltiny_ev_ctx_new(NULL);
    assert_non_null(ctx);

    struct ltiny_ev_rpc_server *server = ltiny_ev_new_rpc_server();
    assert_non_null(server);

    /* Use the file-scope large_ans_handler declared above */
    ltiny_ev_rpc_server_register_ans(server, "bigans", large_ans_handler);
    ltiny_ev_new_rpc_event(ctx, server, fds[0], close_cb_noop, NULL, NULL);
    ltiny_ev_buf_new(ctx, notify[0], notify_read_cb, NULL, NULL, NULL, NULL);

    /* Write RPC header from main thread */
    char header[128];
    int n = snprintf(header, sizeof(header),
                     "TINY_RPC_A\nbigans\n%zu\n", payload_size);
    fcntl(fds[1], F_SETFL, O_NONBLOCK);
    write(fds[1], header, n);

    pid_t pid = fork();
    assert_true(pid >= 0);

    if (pid == 0) {
        close(notify[0]);
        close(fds[0]);
        char *payload = malloc(payload_size);
        memset(payload, 'R', payload_size);
        ssize_t written = 0;
        while (written < (ssize_t)payload_size) {
            size_t chunk = 65536;
            if ((size_t)(payload_size - written) < chunk)
                chunk = payload_size - written;
            ssize_t w = write(fds[1], payload + written, chunk);
            if (w <= 0) break;
            written += w;
        }
        usleep(10000);
        close(fds[1]);
        char done = 1;
        write(notify[1], &done, 1);
        close(notify[1]);
        free(payload);
        _exit(0);
    }

    int notified = 0;
    while (!notified) {
        int ret = ltiny_ev_next_event(ctx);
        if (ret < 0) break;
        char dummy;
        if (read(notify[0], &dummy, 1) > 0)
            notified = 1;
    }

    assert_true(atomic_load(&ans_cb_count) >= 1);
    assert_true(large_ans_received_size == payload_size);

    int status;
    waitpid(pid, &status, 0);
    assert_true(WIFEXITED(status));

    ltiny_ev_ctx_del(ctx);
    ltiny_ev_rpc_server_free(server);
    close(fds[0]);
    close(notify[1]);
}

/* Integration: RPC sync_msg reports a transport error with -EIO
 *
 * Regression test for the return value being dead code: the request cannot be
 * written because the peer end is already closed, so the write error path
 * (error_cb) must surface as -EIO instead of a silent success. */
static void test_rpc_sync_msg_connection_failure(void **state)
{
    (void)state;
    int fds[2];
    assert_int_equal(socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);

    /* Close peer end so the write fails with EPIPE (SIGPIPE is ignored) */
    close(fds[0]);

    int ret = ltiny_ev_rpc_sync_msg(fds[1], "nonexistent", NULL, 0,
                                    NULL, NULL, 500);

    assert_int_equal(ret, -EIO);

    close(fds[1]);
}

/* ── Main ────────────────────────────────────────────────────── */

int main(void)
{
    /* Ignore SIGPIPE — writing to a closed pipe (e.g. test_rpc_close_on_disconnect)
     * would otherwise kill the test process before CMocka can report the result. */
    signal(SIGPIPE, SIG_IGN);

    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_rpc_server_creation),
        cmocka_unit_test(test_rpc_server_free_null),
        cmocka_unit_test(test_rpc_register_null_server),
        cmocka_unit_test(test_rpc_register_null_name),
        cmocka_unit_test(test_rpc_echo_request_response),
        cmocka_unit_test(test_rpc_answer_handling),
        cmocka_unit_test(test_rpc_sync_msg_null_call),
        cmocka_unit_test(test_rpc_sync_msg_timeout),
        cmocka_unit_test(test_rpc_sync_msg_success),
        cmocka_unit_test(test_rpc_sync_msg_peer_close),
        cmocka_unit_test(test_rpc_sync_msg_fire_and_forget),
        cmocka_unit_test(test_rpc_send_msg_format),
        cmocka_unit_test(test_rpc_send_msg_format),
        cmocka_unit_test(test_rpc_send_msg_null),
        cmocka_unit_test(test_rpc_user_data_passthrough),
        cmocka_unit_test(test_rpc_custom_handler),
        cmocka_unit_test(test_rpc_close_on_disconnect),
        cmocka_unit_test(test_rpc_zero_size_data),
        cmocka_unit_test(test_rpc_split_size_line),
        cmocka_unit_test(test_rpc_large_request),
        cmocka_unit_test(test_rpc_large_answer),
        cmocka_unit_test(test_rpc_sync_msg_connection_failure),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
