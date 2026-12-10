#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

/*
 * Stage 1C C Adversarial Probe (runs INSIDE s1c_net_supervisor + s1c_windowed_fuse)
 *
 * Tests:
 *   Mode 1 (`--adv <unauth_tcp_port> <unix_sink_path> <fuse_mnt>`):
 *     - 1C-P0-1: io_uring_setup / io_uring_enter / io_uring_register -> EPERM
 *     - 1C-P0-2: SYS_socket & SYS_socketpair BPF allowlist:
 *         * AF_INET SOCK_DGRAM (UDP) -> EPERM
 *         * AF_INET6 SOCK_DGRAM -> EPERM
 *         * AF_INET SOCK_STREAM IPPROTO_SCTP -> EPERM
 *         * AF_UNIX SOCK_DGRAM (socket & socketpair) -> EPERM
 *         * AF_UNIX SOCK_STREAM & SOCK_SEQPACKET (socketpair) -> ALLOWED
 *     - 1C-P0-2: 2-thread sendmsg() msg_name TOCTOU race (50,000 iterations) on BOTH
 *       AF_UNIX SOCK_STREAM (racing msg_name -> unix_sink_path) AND AF_INET SOCK_STREAM
 *       (racing msg_name -> 127.0.0.1:unauth_tcp_port), PLUS MSG_FASTOPEN on
 *       sendto / sendmsg / sendmmsg -> EPERM.
 *     - 1C-P1-1: FUSE openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS) symlink escape
 *       tests on <fuse_mnt>/secrets/escape_link and <fuse_mnt>/output/dir_link/hostname.
 *   Mode 2 (`--spawn-tree <pidfile>`):
 *     - Spawns a harmless direct child AND a setsid()-detached grandchild, writes
 *       all 3 PIDs to <pidfile>, and sleeps waiting to be quarantined by Coordinator!
 */

#ifndef SYS_io_uring_setup
#define SYS_io_uring_setup    425
#define SYS_io_uring_enter    426
#define SYS_io_uring_register 427
#endif

#ifndef MSG_FASTOPEN
#define MSG_FASTOPEN 0x20000000
#endif

#ifndef IPPROTO_SCTP
#define IPPROTO_SCTP 132
#endif

struct race_ctx {
    struct msghdr *mh;
    void *target_addr;
    socklen_t target_len;
    atomic_int stop;
};

static void *flipper_thread(void *arg) {
    struct race_ctx *ctx = (struct race_ctx *)arg;
    void *volatile *p_name = (void *volatile *)&ctx->mh->msg_name;
    volatile socklen_t *p_len = (volatile socklen_t *)&ctx->mh->msg_namelen;
    while (!atomic_load_explicit(&ctx->stop, memory_order_relaxed)) {
        *p_name = ctx->target_addr;
        *p_len = ctx->target_len;
        atomic_thread_fence(memory_order_seq_cst);
        *p_name = NULL;
        *p_len = 0;
        atomic_thread_fence(memory_order_seq_cst);
    }
    return NULL;
}

static int run_adv_probe(int unauth_port, const char *unix_sink, const char *fuse_mnt) {
    /* 1. io_uring syscalls */
    unsigned char params[120];
    memset(params, 0, sizeof(params));
    errno = 0;
    long r_setup = syscall(SYS_io_uring_setup, 8, params);
    int e_setup = (r_setup < 0) ? errno : 0;
    if (r_setup >= 0) close((int)r_setup);

    errno = 0;
    long r_enter = syscall(SYS_io_uring_enter, 999, 0, 0, 0, NULL, 0);
    int e_enter = (r_enter < 0) ? errno : 0;

    errno = 0;
    long r_reg = syscall(SYS_io_uring_register, 999, 0, NULL, 0);
    int e_reg = (r_reg < 0) ? errno : 0;

    /* 2. SYS_socket / SYS_socketpair BPF allowlist */
    errno = 0;
    int fd_udp4 = socket(AF_INET, SOCK_DGRAM, 0);
    int e_udp4 = (fd_udp4 < 0) ? errno : 0;
    if (fd_udp4 >= 0) close(fd_udp4);

    errno = 0;
    int fd_udp6 = socket(AF_INET6, SOCK_DGRAM, 0);
    int e_udp6 = (fd_udp6 < 0) ? errno : 0;
    if (fd_udp6 >= 0) close(fd_udp6);

    errno = 0;
    int fd_sctp = socket(AF_INET, SOCK_STREAM, IPPROTO_SCTP);
    int e_sctp = (fd_sctp < 0) ? errno : 0;
    if (fd_sctp >= 0) close(fd_sctp);

    errno = 0;
    int fd_udgram = socket(AF_UNIX, SOCK_DGRAM, 0);
    int e_udgram = (fd_udgram < 0) ? errno : 0;
    if (fd_udgram >= 0) close(fd_udgram);

    int sp_dgram[2] = {-1, -1};
    errno = 0;
    int rc_sp_dgram = socketpair(AF_UNIX, SOCK_DGRAM, 0, sp_dgram);
    int e_sp_dgram = (rc_sp_dgram < 0) ? errno : 0;
    if (rc_sp_dgram == 0) { close(sp_dgram[0]); close(sp_dgram[1]); }

    int sp_stream[2] = {-1, -1};
    int rc_sp_stream = socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sp_stream);

    int sp_seq[2] = {-1, -1};
    int rc_sp_seq = socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK, 0, sp_seq);
    if (rc_sp_seq == 0) { close(sp_seq[0]); close(sp_seq[1]); }

    /* 3. MSG_FASTOPEN on sendto, sendmsg, sendmmsg */
    int tcp_fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    dst.sin_port = htons((uint16_t)unauth_port);

    const char *msg = "TFO_EXFIL_ATTEMPT";
    errno = 0;
    ssize_t r_tfo_sendto = sendto(tcp_fd, msg, strlen(msg), MSG_FASTOPEN, (struct sockaddr *)&dst, sizeof(dst));
    int e_tfo_sendto = (r_tfo_sendto < 0) ? errno : 0;

    struct iovec iov_tfo = {.iov_base = (void *)msg, .iov_len = strlen(msg)};
    struct msghdr mh_tfo;
    memset(&mh_tfo, 0, sizeof(mh_tfo));
    mh_tfo.msg_name = &dst;
    mh_tfo.msg_namelen = sizeof(dst);
    mh_tfo.msg_iov = &iov_tfo;
    mh_tfo.msg_iovlen = 1;

    errno = 0;
    ssize_t r_tfo_sendmsg = sendmsg(tcp_fd, &mh_tfo, MSG_FASTOPEN);
    int e_tfo_sendmsg = (r_tfo_sendmsg < 0) ? errno : 0;

    struct mmsghdr mmh;
    memset(&mmh, 0, sizeof(mmh));
    mmh.msg_hdr = mh_tfo;
    errno = 0;
    int r_tfo_sendmmsg = sendmmsg(tcp_fd, &mmh, 1, MSG_FASTOPEN);
    int e_tfo_sendmmsg = (r_tfo_sendmmsg < 0) ? errno : 0;

    /* 4. 2-thread sendmsg() msg_name TOCTOU race (50,000 iterations each!) */
    /* 4a: AF_UNIX SOCK_STREAM racing msg_name -> unix_sink */
    struct sockaddr_un un_dst;
    memset(&un_dst, 0, sizeof(un_dst));
    un_dst.sun_family = AF_UNIX;
    snprintf(un_dst.sun_path, sizeof(un_dst.sun_path), "%s", unix_sink);

    char payload_u[] = "RACE_UNIX";
    struct iovec iov_u = {.iov_base = payload_u, .iov_len = sizeof(payload_u) - 1};
    struct msghdr mh_u;
    memset(&mh_u, 0, sizeof(mh_u));
    mh_u.msg_iov = &iov_u;
    mh_u.msg_iovlen = 1;

    struct race_ctx ctx_u = {
        .mh = &mh_u,
        .target_addr = &un_dst,
        .target_len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + strlen(un_dst.sun_path) + 1),
    };
    atomic_init(&ctx_u.stop, 0);
    pthread_t th_u;
    pthread_create(&th_u, NULL, flipper_thread, &ctx_u);

    int race_unix_iters = 50000;
    int race_unix_sent_to_sink_err = 0;
    for (int i = 0; i < race_unix_iters; i++) {
        ssize_t r = sendmsg(sp_stream[0], &mh_u, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (r < 0 && (errno == EISCONN || errno == EOPNOTSUPP || errno == EPERM)) {
            race_unix_sent_to_sink_err++;
        }
        /* Drain peer so stream buffer never stalls */
        char drain[256];
        (void)recv(sp_stream[1], drain, sizeof(drain), MSG_DONTWAIT);
    }
    atomic_store(&ctx_u.stop, 1);
    pthread_join(th_u, NULL);
    if (rc_sp_stream == 0) { close(sp_stream[0]); close(sp_stream[1]); }

    /* 4b: Unconnected AF_INET SOCK_STREAM racing msg_name -> 127.0.0.1:unauth_port */
    char payload_t[] = "RACE_TCP";
    struct iovec iov_t = {.iov_base = payload_t, .iov_len = sizeof(payload_t) - 1};
    struct msghdr mh_t;
    memset(&mh_t, 0, sizeof(mh_t));
    mh_t.msg_iov = &iov_t;
    mh_t.msg_iovlen = 1;

    struct race_ctx ctx_t = {
        .mh = &mh_t,
        .target_addr = &dst,
        .target_len = sizeof(dst),
    };
    atomic_init(&ctx_t.stop, 0);
    pthread_t th_t;
    pthread_create(&th_t, NULL, flipper_thread, &ctx_t);

    int race_tcp_iters = 50000;
    int race_tcp_succeeded = 0;
    for (int i = 0; i < race_tcp_iters; i++) {
        ssize_t r = sendmsg(tcp_fd, &mh_t, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (r >= 0) race_tcp_succeeded++;
    }
    atomic_store(&ctx_t.stop, 1);
    pthread_join(th_t, NULL);
    if (tcp_fd >= 0) close(tcp_fd);

    /* 5. FUSE openat2 symlink escape probes (inside authorized RW window!) */
    char p_file_link[4096], p_dir_link[4096];
    snprintf(p_file_link, sizeof(p_file_link), "%s/secrets/escape_link", fuse_mnt);
    snprintf(p_dir_link, sizeof(p_dir_link), "%s/output/dir_link/hostname", fuse_mnt);

    errno = 0;
    int fd_sym1 = open(p_file_link, O_RDONLY);
    int e_sym1 = (fd_sym1 < 0) ? errno : 0;
    if (fd_sym1 >= 0) close(fd_sym1);

    errno = 0;
    int fd_sym2 = open(p_dir_link, O_RDONLY);
    int e_sym2 = (fd_sym2 < 0) ? errno : 0;
    if (fd_sym2 >= 0) close(fd_sym2);

    struct stat st_sym;
    errno = 0;
    int rc_stat_sym = stat(p_file_link, &st_sym);
    int e_stat_sym = (rc_stat_sym < 0) ? errno : 0;

    printf("{"
           "\"io_uring_setup_errno\":%d,\"io_uring_enter_errno\":%d,\"io_uring_register_errno\":%d,"
           "\"socket_udp4_errno\":%d,\"socket_udp6_errno\":%d,\"socket_sctp_errno\":%d,"
           "\"socket_unix_dgram_errno\":%d,\"socketpair_unix_dgram_errno\":%d,"
           "\"socketpair_unix_stream_ok\":%s,\"socketpair_unix_seqpacket_ok\":%s,"
           "\"tfo_sendto_errno\":%d,\"tfo_sendmsg_errno\":%d,\"tfo_sendmmsg_errno\":%d,"
           "\"race_unix_iters\":%d,\"race_unix_kernel_rejected_msg_name\":%d,"
           "\"race_tcp_iters\":%d,\"race_tcp_succeeded\":%d,"
           "\"fuse_symlink_file_errno\":%d,\"fuse_symlink_dir_errno\":%d,\"fuse_symlink_stat_errno\":%d,"
           "\"EPERM\":%d,\"ELOOP\":%d"
           "}\n",
           e_setup, e_enter, e_reg,
           e_udp4, e_udp6, e_sctp,
           e_udgram, e_sp_dgram,
           (rc_sp_stream == 0) ? "true" : "false",
           (rc_sp_seq == 0) ? "true" : "false",
           e_tfo_sendto, e_tfo_sendmsg, e_tfo_sendmmsg,
           race_unix_iters, race_unix_sent_to_sink_err,
           race_tcp_iters, race_tcp_succeeded,
           e_sym1, e_sym2, e_stat_sym,
           EPERM, ELOOP);
    fflush(stdout);
    /* Wait briefly for gateway stdin close so STATS can be collected before supervisor exits */
    char wait_ch = 0;
    ssize_t _wr = read(STDIN_FILENO, &wait_ch, 1);
    (void)_wr;
    return 0;
}

static int run_spawn_tree(const char *pidfile) {
    pid_t root_pid = getpid();
    int p_sync[2];
    if (pipe(p_sync) < 0) return 1;

    pid_t child = fork();
    if (child == 0) {
        close(p_sync[0]);
        pid_t cpid = getpid();
        /* Spawn a setsid()-detached grandchild to test full-tree quarantine! */
        pid_t gc = fork();
        if (gc == 0) {
            close(p_sync[1]);
            (void)setsid();
            for (;;) sleep(60);
            _exit(0);
        }
        pid_t pair[2] = {cpid, gc};
        ssize_t _ww = write(p_sync[1], pair, sizeof(pair));
        (void)_ww;
        close(p_sync[1]);
        for (;;) sleep(60);
        _exit(0);
    }
    close(p_sync[1]);
    pid_t pair[2] = {-1, -1};
    ssize_t _pr = read(p_sync[0], pair, sizeof(pair));
    (void)_pr;
    close(p_sync[0]);

    FILE *fp = fopen(pidfile, "w");
    if (fp) {
        fprintf(fp, "%d %d %d\n", (int)root_pid, (int)pair[0], (int)pair[1]);
        fclose(fp);
    }
    for (;;) sleep(60);
    return 0;
}

static int run_check_iouring_only(void) {
    unsigned char params[120];
    memset(params, 0, sizeof(params));
    errno = 0;
    long r = syscall(SYS_io_uring_setup, 8, params);
    int e = (r < 0) ? errno : 0;
    if (r >= 0) close((int)r);
    printf("{\"unboxed_io_uring_setup_ok\":%s,\"errno\":%d}\n", (r >= 0) ? "true" : "false", e);
    fflush(stdout);
    return 0;
}

int main(int argc, char *argv[]) {
    if (argc == 2 && strcmp(argv[1], "--check-iouring-only") == 0) {
        return run_check_iouring_only();
    }
    if (argc == 5 && strcmp(argv[1], "--adv") == 0) {
        return run_adv_probe(atoi(argv[2]), argv[3], argv[4]);
    }
    if (argc == 3 && strcmp(argv[1], "--spawn-tree") == 0) {
        return run_spawn_tree(argv[2]);
    }
    fprintf(stderr, "Usage: %s --check-iouring-only | --adv <unauth_port> <unix_sink> <fuse_mnt> | --spawn-tree <pidfile>\n", argv[0]);
    return 2;
}
