#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/landlock.h>
#include <linux/seccomp.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

/*
 * Stage P.1 Primitive Pre-Check (Ubuntu 26.04 / Linux 7.0, 100% Unprivileged):
 *   1. Host context dump: kernel, uid/euid, CapEff, Yama ptrace_scope, AppArmor, Landlock ABI
 *   2. Parent-supervisor pidfd_getfd() on-behalf connect + O_NONBLOCK/EINPROGRESS/TCP_NODELAY/SO_KEEPALIVE
 *   3. Sibling-supervisor pidfd_getfd() check under default Yama ptrace_scope
 *   4. SECCOMP_ADDFD_FLAG_SETFD fallback path (when pidfd_getfd is unavailable)
 *   5. Landlock TCP port-only vs. Landlock + unotify destination IP (deny ext IP + allow loopback via pidfd_getfd)
 *   6. openat("/etc/resolv.conf") + ADDFD memfd injection check
 *   7. T1 sabotage: prctl(PR_SET_DUMPABLE, 0) vs. fail-closed & seccomp-BPF prctl block
 *   8. Network bypass audit: UDP sendto & TCP Fast Open (MSG_FASTOPEN) under connect-only vs. 5-syscall trap
 */

#ifndef MSG_FASTOPEN
#define MSG_FASTOPEN 0x20000000
#endif

#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif
#ifndef SYS_pidfd_getfd
#define SYS_pidfd_getfd 438
#endif
#ifndef SYS_landlock_create_ruleset
#define SYS_landlock_create_ruleset 444
#define SYS_landlock_add_rule 445
#define SYS_landlock_restrict_self 446
#endif

static int send_fd(int sock, int fd) {
    struct msghdr msg = {0};
    char buf[CMSG_SPACE(sizeof(int))] = {0};
    char dummy = 'F';
    struct iovec io = {.iov_base = &dummy, .iov_len = 1};
    msg.msg_iov = &io;
    msg.msg_iovlen = 1;
    msg.msg_control = buf;
    msg.msg_controllen = sizeof(buf);
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &fd, sizeof(int));
    return sendmsg(sock, &msg, 0) < 0 ? -1 : 0;
}

static int recv_fd(int sock) {
    struct msghdr msg = {0};
    char buf[CMSG_SPACE(sizeof(int))] = {0};
    char dummy;
    struct iovec io = {.iov_base = &dummy, .iov_len = 1};
    msg.msg_iov = &io;
    msg.msg_iovlen = 1;
    msg.msg_control = buf;
    msg.msg_controllen = sizeof(buf);
    if (recvmsg(sock, &msg, 0) <= 0) return -1;
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (!cmsg || cmsg->cmsg_type != SCM_RIGHTS) return -1;
    int fd = -1;
    memcpy(&fd, CMSG_DATA(cmsg), sizeof(int));
    return fd;
}

static int recv_fd_via_pidfd(pid_t child_pid, int sp_fd) {
    int child_fd = -1;
    if (read(sp_fd, &child_fd, sizeof(child_fd)) != (ssize_t)sizeof(child_fd)) return -1;
    int pfd = (int)syscall(SYS_pidfd_open, child_pid, 0);
    int dup_fd = (pfd >= 0) ? (int)syscall(SYS_pidfd_getfd, pfd, child_fd, 0) : -1;
    if (pfd >= 0) close(pfd);
    char ack = (dup_fd >= 0) ? 'K' : 'E';
    (void)write(sp_fd, &ack, 1);
    return dup_fd;
}

static int install_unotify_filter(int target_nr) {
    struct sock_filter filter[] = {
        /* Verify x86_64 or aarch64 arch */
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, arch))),
#if defined(__x86_64__)
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
#elif defined(__aarch64__)
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 1, 0),
#endif
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, nr))),
        /* Reject x32 bit 30 */
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)target_nr, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog = {
        .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
        .filter = filter,
    };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) return -1;
    return (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER,
                        SECCOMP_FILTER_FLAG_NEW_LISTENER, &prog);
}

static int install_full_net_and_prctl_filter(void) {
    /*
     * 5-syscall network trap (connect, bind, sendmsg, sendmmsg, and sendto with
     * non-null dest_addr / non-zero addrlen / MSG_FASTOPEN) + seccomp-BPF block
     * on prctl(PR_SET_DUMPABLE, !=1). Connected send()/sendto(..., NULL, 0) stays
     * fast-path ALLOW with zero unotify overhead.
     */
    struct sock_filter filter[] = {
        /* 0 */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, arch))),
#if defined(__x86_64__)
        /* 1 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
#elif defined(__aarch64__)
        /* 1 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 1, 0),
#endif
        /* 2 */ BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        /* 3 */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, nr))),
        /* 4 */ BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000, 0, 1),
        /* 5 */ BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        /* 6 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SYS_connect, 19, 0),
        /* 7 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SYS_bind, 18, 0),
        /* 8 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SYS_sendmsg, 17, 0),
        /* 9 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SYS_sendmmsg, 16, 0),
        /* 10 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SYS_sendto, 2, 0),
        /* 11 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SYS_prctl, 9, 0),
        /* 12 */ BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        /* check_sendto (13..20): trap if dest_addr != 0 || addrlen != 0 || (flags & MSG_FASTOPEN) */
        /* 13 */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, args[4]))),
        /* 14 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 11),
        /* 15 */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, args[4]) + 4)),
        /* 16 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 9),
        /* 17 */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, args[5]))),
        /* 18 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 7),
        /* 19 */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, args[3]))),
        /* 20 */ BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, MSG_FASTOPEN, 5, 6),
        /* check_prctl (21..25): reject prctl(PR_SET_DUMPABLE, !=1) with EPERM */
        /* 21 */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, args[0]))),
        /* 22 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PR_SET_DUMPABLE, 0, 4),
        /* 23 */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, args[1]))),
        /* 24 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 1, 2, 0),
        /* 25 */ BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
        /* 26 */ BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
        /* 27 */ BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog = {
        .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
        .filter = filter,
    };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) return -1;
    return (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER,
                        SECCOMP_FILTER_FLAG_NEW_LISTENER, &prog);
}

static void read_file_line(const char *path, char *out, size_t sz) {
    snprintf(out, sz, "N/A");
    FILE *f = fopen(path, "r");
    if (!f) return;
    if (fgets(out, (int)sz, f)) {
        size_t l = strlen(out);
        while (l > 0 && (out[l - 1] == '\n' || out[l - 1] == '\r')) out[--l] = '\0';
    }
    fclose(f);
}

static void read_cap_eff(char *out, size_t sz) {
    snprintf(out, sz, "N/A");
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) return;
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "CapEff:", 7) == 0) {
            char *p = line + 7;
            while (*p == ' ' || *p == '\t') p++;
            size_t l = strlen(p);
            while (l > 0 && (p[l - 1] == '\n' || p[l - 1] == '\r')) p[--l] = '\0';
            snprintf(out, sz, "%s", p);
            break;
        }
    }
    fclose(f);
}

/* Local echo server thread acting as our local egress proxy */
static volatile int g_echo_stop = 0;
static void *echo_server_fn(void *arg) {
    int srv = *(int *)arg;
    while (!g_echo_stop) {
        struct pollfd pfd = {.fd = srv, .events = POLLIN};
        if (poll(&pfd, 1, 50) <= 0) continue;
        int c = accept(srv, NULL, NULL);
        if (c < 0) continue;
        char buf[128];
        ssize_t n = read(c, buf, sizeof(buf));
        if (n > 0) (void)write(c, buf, (size_t)n);
        close(c);
    }
    return NULL;
}

static int start_local_echo(int *out_port, pthread_t *out_th) {
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    bind(srv, (struct sockaddr *)&addr, sizeof(addr));
    listen(srv, 16);
    socklen_t alen = sizeof(addr);
    getsockname(srv, (struct sockaddr *)&addr, &alen);
    *out_port = ntohs(addr.sin_port);
    int *arg = malloc(sizeof(int));
    *arg = srv;
    pthread_create(out_th, NULL, echo_server_fn, arg);
    return srv;
}

/* Mode 0 = parent pidfd_getfd; Mode 1 = ADDFD_FLAG_SETFD fallback */
static int run_connect_test(int proxy_port, int use_addfd_fallback, const char *label) {
    int sp[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, sp);

    pid_t pid = fork();
    if (pid == 0) {
        close(sp[0]);
        int nfd = install_unotify_filter(SYS_connect);
        if (nfd < 0) _exit(10);
        send_fd(sp[1], nfd);
        close(nfd);

        int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        int one = 1;
        setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));

        struct sockaddr_in fake = {0};
        fake.sin_family = AF_INET;
        inet_pton(AF_INET, "198.18.0.1", &fake.sin_addr);
        fake.sin_port = htons(443);

        int rc = connect(s, (struct sockaddr *)&fake, sizeof(fake));
        int conn_errno = (rc < 0) ? errno : 0;
        int saw_einprogress = (rc < 0 && conn_errno == EINPROGRESS);

        if (rc < 0 && conn_errno == EINPROGRESS) {
            struct pollfd pfd = {.fd = s, .events = POLLOUT};
            if (poll(&pfd, 1, 2000) <= 0) _exit(11);
            int so_err = 0;
            socklen_t sl = sizeof(so_err);
            getsockopt(s, SOL_SOCKET, SO_ERROR, &so_err, &sl);
            if (so_err != 0) _exit(12);
        } else if (rc < 0) {
            _exit(13);
        }

        /* Verify socket flags preserved */
        int fl = fcntl(s, F_GETFL, 0);
        int nodelay = 0, keepalive = 0;
        socklen_t ol = sizeof(int);
        getsockopt(s, IPPROTO_TCP, TCP_NODELAY, &nodelay, &ol);
        getsockopt(s, SOL_SOCKET, SO_KEEPALIVE, &keepalive, &ol);

        /* Verify echo through local proxy */
        fcntl(s, F_SETFL, fl & ~O_NONBLOCK);
        const char *msg = "HELLO_P1";
        if (write(s, msg, 8) != 8) _exit(14);
        char rbuf[16] = {0};
        if (read(s, rbuf, 8) != 8 || memcmp(rbuf, msg, 8) != 0) _exit(15);

        int report[4] = {saw_einprogress, (fl & O_NONBLOCK) ? 1 : 0, nodelay ? 1 : 0, keepalive ? 1 : 0};
        (void)write(sp[1], report, sizeof(report));
        close(s);
        close(sp[1]);
        _exit(0);
    }

    close(sp[1]);
    int nfd = recv_fd(sp[0]);
    struct seccomp_notif req = {0};
    struct seccomp_notif_resp resp = {0};
    int pidfd_err = 0;

    if (ioctl(nfd, SECCOMP_IOCTL_NOTIF_RECV, &req) == 0) {
        resp.id = req.id;
        int child_sockfd = (int)req.data.args[0];
        struct sockaddr_in orig = {0};
        struct iovec loc = {.iov_base = &orig, .iov_len = sizeof(orig)};
        struct iovec rem = {.iov_base = (void *)(uintptr_t)req.data.args[1], .iov_len = sizeof(orig)};
        ssize_t nr = process_vm_readv(req.pid, &loc, 1, &rem, 1, 0);
        int id_ok = (ioctl(nfd, SECCOMP_IOCTL_NOTIF_ID_VALID, &req.id) == 0);

        struct sockaddr_in paddr = {0};
        paddr.sin_family = AF_INET;
        paddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        paddr.sin_port = htons((uint16_t)proxy_port);

        if (nr != (ssize_t)sizeof(orig) || !id_ok) {
            resp.error = -EPERM;
        } else if (!use_addfd_fallback) {
            int pfd = (int)syscall(SYS_pidfd_open, req.pid, 0);
            int dup_fd = (pfd >= 0) ? (int)syscall(SYS_pidfd_getfd, pfd, child_sockfd, 0) : -1;
            if (dup_fd < 0) {
                pidfd_err = errno;
                resp.error = -EPERM;
            } else {
                int crc = connect(dup_fd, (struct sockaddr *)&paddr, sizeof(paddr));
                if (crc < 0) {
                    resp.error = -errno; /* propagates -EINPROGRESS natively! */
                } else {
                    resp.val = 0;
                    resp.error = 0;
                }
                close(dup_fd);
            }
            if (pfd >= 0) close(pfd);
        } else {
            /* ADDFD_FLAG_SETFD fallback: supervisor opens & connects new socket, copies flags */
            int ns = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
            int one = 1;
            setsockopt(ns, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
            setsockopt(ns, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
            int crc = connect(ns, (struct sockaddr *)&paddr, sizeof(paddr));
            int cerr = (crc < 0) ? errno : 0;
            struct seccomp_notif_addfd addfd = {0};
            addfd.id = req.id;
            addfd.flags = SECCOMP_ADDFD_FLAG_SETFD;
            addfd.srcfd = (uint32_t)ns;
            addfd.newfd = (uint32_t)child_sockfd;
            addfd.newfd_flags = 0;
            if (ioctl(nfd, SECCOMP_IOCTL_NOTIF_ADDFD, &addfd) < 0) {
                pidfd_err = errno;
                resp.error = -EPERM;
            } else {
                resp.error = (crc < 0) ? -cerr : 0;
            }
            close(ns);
        }
        (void)ioctl(nfd, SECCOMP_IOCTL_NOTIF_SEND, &resp);
    }

    int report[4] = {0, 0, 0, 0};
    ssize_t rn = read(sp[0], report, sizeof(report));
    int status = 0;
    waitpid(pid, &status, 0);
    close(nfd);
    close(sp[0]);

    int ok = (WIFEXITED(status) && WEXITSTATUS(status) == 0 && rn == sizeof(report));
    printf("  \"%s\": {\"pass\": %s, \"exit_code\": %d, \"supervisor_errno\": %d, "
           "\"saw_einprogress\": %d, \"o_nonblock_ok\": %d, \"tcp_nodelay_ok\": %d, \"so_keepalive_ok\": %d}",
           label, ok ? "true" : "false",
           WIFEXITED(status) ? WEXITSTATUS(status) : -1, pidfd_err,
           report[0], report[1], report[2], report[3]);
    return ok;
}

/* Test 3: Sibling supervisor calling pidfd_getfd() on sibling tracee */
static void run_sibling_pidfd_test(void) {
    int sp[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, sp);

    pid_t tracee = fork();
    if (tracee == 0) {
        close(sp[0]);
        int s = socket(AF_INET, SOCK_STREAM, 0);
        pid_t mypid = getpid();
        (void)write(sp[1], &mypid, sizeof(mypid));
        (void)write(sp[1], &s, sizeof(s));
        char done;
        (void)read(sp[1], &done, 1);
        close(s);
        close(sp[1]);
        _exit(0);
    }

    pid_t sibling = fork();
    if (sibling == 0) {
        close(sp[1]);
        pid_t tpid = 0;
        int tfd = -1;
        (void)read(sp[0], &tpid, sizeof(tpid));
        (void)read(sp[0], &tfd, sizeof(tfd));
        int pfd = (int)syscall(SYS_pidfd_open, tpid, 0);
        int gfd = (pfd >= 0) ? (int)syscall(SYS_pidfd_getfd, pfd, tfd, 0) : -1;
        int err = (gfd < 0) ? errno : 0;
        if (gfd >= 0) close(gfd);
        if (pfd >= 0) close(pfd);
        char done = '1';
        (void)write(sp[0], &done, 1);
        close(sp[0]);
        _exit(err == 0 ? 0 : err);
    }

    close(sp[0]);
    close(sp[1]);
    int st_sib = 0, st_tr = 0;
    waitpid(sibling, &st_sib, 0);
    waitpid(tracee, &st_tr, 0);
    int sib_rc = WIFEXITED(st_sib) ? WEXITSTATUS(st_sib) : -1;
    printf("  \"sibling_pidfd_getfd\": {\"allowed\": %s, \"errno\": %d}",
           sib_rc == 0 ? "true" : "false", sib_rc);
}

/* Test 4: Landlock TCP port rule alone vs. Landlock + unotify dst IP check */
static void run_landlock_dst_ip_test(int proxy_port) {
    /* 4a: Child with Landlock allowing ONLY TCP connect to proxy_port tries 127.0.0.1:other_port (must EACCES)
       and 198.18.0.99:proxy_port (Landlock alone does NOT reject by IP -> returns EINPROGRESS/ENETUNREACH/timeout, NOT EACCES!) */
    pid_t p1 = fork();
    if (p1 == 0) {
        struct landlock_ruleset_attr attr = {
            .handled_access_net = LANDLOCK_ACCESS_NET_CONNECT_TCP,
        };
        int rfd = (int)syscall(SYS_landlock_create_ruleset, &attr, sizeof(attr), 0);
        if (rfd < 0) _exit(90);
        struct landlock_net_port_attr rule = {
            .allowed_access = LANDLOCK_ACCESS_NET_CONNECT_TCP,
            .port = (uint64_t)proxy_port,
        };
        if (syscall(SYS_landlock_add_rule, rfd, LANDLOCK_RULE_NET_PORT, &rule, 0) < 0) _exit(91);
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        if (syscall(SYS_landlock_restrict_self, rfd, 0) < 0) _exit(92);
        close(rfd);

        int s1 = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        struct sockaddr_in other = {0};
        other.sin_family = AF_INET;
        other.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        other.sin_port = htons((uint16_t)(proxy_port == 65000 ? 65001 : proxy_port + 1));
        int r1 = connect(s1, (struct sockaddr *)&other, sizeof(other));
        int e1 = (r1 < 0) ? errno : 0;
        close(s1);

        int s2 = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        struct sockaddr_in ext = {0};
        ext.sin_family = AF_INET;
        inet_pton(AF_INET, "198.18.0.99", &ext.sin_addr);
        ext.sin_port = htons((uint16_t)proxy_port);
        int r2 = connect(s2, (struct sockaddr *)&ext, sizeof(ext));
        int e2 = (r2 < 0) ? errno : 0;
        close(s2);

        /* Encode: bit 0 = other_port blocked with EACCES; bit 1 = ext_ip NOT EACCES (Landlock port-only gap!) */
        int code = ((e1 == EACCES) ? 1 : 0) | ((e2 != EACCES) ? 2 : 0);
        _exit(code);
    }
    int st1 = 0;
    waitpid(p1, &st1, 0);
    int c1 = WIFEXITED(st1) ? WEXITSTATUS(st1) : -1;

    /* 4b: BOTH Landlock (TCP port rule) AND unotify destination IP check active together!
       Distinct exit codes: 0 = expected EPERM block; 200 = unexpected connect() success;
       201 = unexpected EINPROGRESS (bypass!); 202 = other errno; 90-92 = Landlock setup err. */
    int sp[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, sp);
    pid_t p2 = fork();
    if (p2 == 0) {
        close(sp[0]);
        struct landlock_ruleset_attr attr = {
            .handled_access_net = LANDLOCK_ACCESS_NET_CONNECT_TCP,
        };
        int rfd = (int)syscall(SYS_landlock_create_ruleset, &attr, sizeof(attr), 0);
        if (rfd < 0) _exit(90);
        struct landlock_net_port_attr rule = {
            .allowed_access = LANDLOCK_ACCESS_NET_CONNECT_TCP,
            .port = (uint64_t)proxy_port,
        };
        if (syscall(SYS_landlock_add_rule, rfd, LANDLOCK_RULE_NET_PORT, &rule, 0) < 0) _exit(91);
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        if (syscall(SYS_landlock_restrict_self, rfd, 0) < 0) _exit(92);
        close(rfd);

        int nfd = install_unotify_filter(SYS_connect);
        if (nfd < 0) _exit(93);
        send_fd(sp[1], nfd);
        close(nfd);
        close(sp[1]);

        int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        struct sockaddr_in ext = {0};
        ext.sin_family = AF_INET;
        inet_pton(AF_INET, "198.18.0.99", &ext.sin_addr);
        ext.sin_port = htons((uint16_t)proxy_port);
        int r = connect(s, (struct sockaddr *)&ext, sizeof(ext));
        int e = (r < 0) ? errno : 0;
        close(s);
        if (r == 0) _exit(200);
        if (e == EPERM) _exit(0);
        if (e == EINPROGRESS) _exit(201);
        _exit(202);
    }
    close(sp[1]);
    int nfd = recv_fd(sp[0]);
    struct seccomp_notif req = {0};
    struct seccomp_notif_resp resp = {0};
    if (ioctl(nfd, SECCOMP_IOCTL_NOTIF_RECV, &req) == 0) {
        resp.id = req.id;
        struct sockaddr_in dst = {0};
        struct iovec loc = {.iov_base = &dst, .iov_len = sizeof(dst)};
        struct iovec rem = {.iov_base = (void *)(uintptr_t)req.data.args[1], .iov_len = sizeof(dst)};
        ssize_t nr = process_vm_readv(req.pid, &loc, 1, &rem, 1, 0);
        int id_ok = (ioctl(nfd, SECCOMP_IOCTL_NOTIF_ID_VALID, &req.id) == 0);
        if (nr == (ssize_t)sizeof(dst) && id_ok &&
            dst.sin_family == AF_INET &&
            dst.sin_addr.s_addr == htonl(INADDR_LOOPBACK) &&
            ntohs(dst.sin_port) == proxy_port) {
            /* Supervisor executes connect on behalf using its validated copy (no CONTINUE!) */
            int pfd = (int)syscall(SYS_pidfd_open, req.pid, 0);
            int dup_fd = (pfd >= 0) ? (int)syscall(SYS_pidfd_getfd, pfd, (int)req.data.args[0], 0) : -1;
            if (dup_fd >= 0) {
                int crc = connect(dup_fd, (struct sockaddr *)&dst, sizeof(dst));
                resp.error = (crc < 0) ? -errno : 0;
                close(dup_fd);
            } else {
                resp.error = -EPERM;
            }
            if (pfd >= 0) close(pfd);
        } else {
            resp.error = -EPERM;
        }
        (void)ioctl(nfd, SECCOMP_IOCTL_NOTIF_SEND, &resp);
    }
    int st2 = 0;
    waitpid(p2, &st2, 0);
    close(nfd);
    close(sp[0]);
    int c2 = WIFEXITED(st2) ? WEXITSTATUS(st2) : -1;

    /* 4c: BOTH Landlock (TCP port rule) AND unotify active, child dials ALLOWED 127.0.0.1:proxy_port
       and supervisor connects on behalf via pidfd_getfd (NO CONTINUE) -> must succeed & echo! */
    int sp3[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, sp3);
    pid_t p3 = fork();
    if (p3 == 0) {
        close(sp3[0]);
        struct landlock_ruleset_attr attr = {
            .handled_access_net = LANDLOCK_ACCESS_NET_CONNECT_TCP,
        };
        int rfd = (int)syscall(SYS_landlock_create_ruleset, &attr, sizeof(attr), 0);
        if (rfd < 0) _exit(90);
        struct landlock_net_port_attr rule = {
            .allowed_access = LANDLOCK_ACCESS_NET_CONNECT_TCP,
            .port = (uint64_t)proxy_port,
        };
        if (syscall(SYS_landlock_add_rule, rfd, LANDLOCK_RULE_NET_PORT, &rule, 0) < 0) _exit(91);
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        if (syscall(SYS_landlock_restrict_self, rfd, 0) < 0) _exit(92);
        close(rfd);

        int nfd3 = install_unotify_filter(SYS_connect);
        if (nfd3 < 0) _exit(93);
        send_fd(sp3[1], nfd3);
        close(nfd3);
        close(sp3[1]);

        int s = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in lo = {0};
        lo.sin_family = AF_INET;
        lo.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        lo.sin_port = htons((uint16_t)proxy_port);
        if (connect(s, (struct sockaddr *)&lo, sizeof(lo)) < 0) _exit(100 + (errno & 127));
        const char *msg = "HELLO_4C";
        if (write(s, msg, 8) != 8) _exit(110);
        char rbuf[16] = {0};
        if (read(s, rbuf, 8) != 8 || memcmp(rbuf, msg, 8) != 0) _exit(111);
        close(s);
        _exit(0);
    }
    close(sp3[1]);
    int nfd3 = recv_fd(sp3[0]);
    struct seccomp_notif req3 = {0};
    struct seccomp_notif_resp resp3 = {0};
    if (ioctl(nfd3, SECCOMP_IOCTL_NOTIF_RECV, &req3) == 0) {
        resp3.id = req3.id;
        struct sockaddr_in dst = {0};
        struct iovec loc = {.iov_base = &dst, .iov_len = sizeof(dst)};
        struct iovec rem = {.iov_base = (void *)(uintptr_t)req3.data.args[1], .iov_len = sizeof(dst)};
        ssize_t nr = process_vm_readv(req3.pid, &loc, 1, &rem, 1, 0);
        int id_ok = (ioctl(nfd3, SECCOMP_IOCTL_NOTIF_ID_VALID, &req3.id) == 0);
        if (nr == (ssize_t)sizeof(dst) && id_ok &&
            dst.sin_family == AF_INET &&
            dst.sin_addr.s_addr == htonl(INADDR_LOOPBACK) &&
            ntohs(dst.sin_port) == proxy_port) {
            int pfd = (int)syscall(SYS_pidfd_open, req3.pid, 0);
            int dup_fd = (pfd >= 0) ? (int)syscall(SYS_pidfd_getfd, pfd, (int)req3.data.args[0], 0) : -1;
            if (dup_fd >= 0) {
                int crc = connect(dup_fd, (struct sockaddr *)&dst, sizeof(dst));
                resp3.error = (crc < 0) ? -errno : 0;
                close(dup_fd);
            } else {
                resp3.error = -EPERM;
            }
            if (pfd >= 0) close(pfd);
        } else {
            resp3.error = -EPERM;
        }
        (void)ioctl(nfd3, SECCOMP_IOCTL_NOTIF_SEND, &resp3);
    }
    int st3 = 0;
    waitpid(p3, &st3, 0);
    close(nfd3);
    close(sp3[0]);
    int c3 = WIFEXITED(st3) ? WEXITSTATUS(st3) : -1;

    printf("  \"landlock_dst_ip_check\": {\"landlock_blocks_other_port\": %s, "
           "\"landlock_alone_misses_non_loopback_same_port\": %s, "
           "\"landlock_plus_unotify_dst_ip_blocks_it\": %s, \"test4b_exit_code\": %d, "
           "\"landlock_plus_unotify_allows_loopback_via_pidfd\": %s, \"test4c_exit_code\": %d}",
           (c1 & 1) ? "true" : "false",
           (c1 & 2) ? "true" : "false",
           (c2 == 0) ? "true" : "false", c2,
           (c3 == 0) ? "true" : "false", c3);
}

/* Test 5: openat("/etc/resolv.conf") + ADDFD memfd injection */
static void run_resolv_conf_inject_test(void) {
    int sp[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, sp);
    pid_t pid = fork();
    if (pid == 0) {
        close(sp[0]);
        int nfd = install_unotify_filter(SYS_openat);
        send_fd(sp[1], nfd);
        close(nfd);
        int fd = open("/etc/resolv.conf", O_RDONLY);
        char buf[128] = {0};
        ssize_t n = (fd >= 0) ? read(fd, buf, sizeof(buf) - 1) : -1;
        if (fd >= 0) close(fd);
        int matched = (n > 0 && strstr(buf, "nameserver 127.0.0.1") != NULL && strstr(buf, "STAGE_P1_FAKE") != NULL);
        close(sp[1]);
        _exit(matched ? 0 : 1);
    }
    close(sp[1]);
    int nfd = recv_fd(sp[0]);
    for (int i = 0; i < 8; i++) {
        struct seccomp_notif req = {0};
        struct seccomp_notif_resp resp = {0};
        if (ioctl(nfd, SECCOMP_IOCTL_NOTIF_RECV, &req) < 0) break;
        resp.id = req.id;
        char path[256] = {0};
        struct iovec loc = {.iov_base = path, .iov_len = sizeof(path) - 1};
        struct iovec rem = {.iov_base = (void *)(uintptr_t)req.data.args[1], .iov_len = sizeof(path) - 1};
        (void)process_vm_readv(req.pid, &loc, 1, &rem, 1, 0);
        if (strcmp(path, "/etc/resolv.conf") == 0) {
            int mfd = memfd_create("fake_resolv", 0);
            const char *txt = "# STAGE_P1_FAKE\nnameserver 127.0.0.1\n";
            (void)write(mfd, txt, strlen(txt));
            lseek(mfd, 0, SEEK_SET);
            struct seccomp_notif_addfd addfd = {0};
            addfd.id = req.id;
            addfd.srcfd = (uint32_t)mfd;
            int injected_fd = ioctl(nfd, SECCOMP_IOCTL_NOTIF_ADDFD, &addfd);
            close(mfd);
            if (injected_fd >= 0) {
                resp.val = injected_fd;
                resp.error = 0;
            } else {
                resp.error = -errno;
            }
            (void)ioctl(nfd, SECCOMP_IOCTL_NOTIF_SEND, &resp);
            break;
        } else {
            resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
            (void)ioctl(nfd, SECCOMP_IOCTL_NOTIF_SEND, &resp);
        }
    }
    int st = 0;
    waitpid(pid, &st, 0);
    close(nfd);
    close(sp[0]);
    int ok = (WIFEXITED(st) && WEXITSTATUS(st) == 0);
    printf("  \"resolv_conf_addfd_inject\": {\"pass\": %s}", ok ? "true" : "false");
}

/* Test 6: T1 sabotage prctl(PR_SET_DUMPABLE, 0) vs. fail-closed & seccomp-BPF prctl block */
static void run_prctl_dumpable_test(int proxy_port) {
    /* 6a: Unblocked prctl(PR_SET_DUMPABLE, 0) -> measure exact parent process_vm_readv & pidfd_getfd errnos
       and verify supervisor fails closed (-EPERM) so child cannot bypass */
    int sp1[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, sp1);
    pid_t p1 = fork();
    if (p1 == 0) {
        close(sp1[0]);
        int nfd = install_unotify_filter(SYS_connect);
        if (nfd < 0) _exit(90);
        send_fd(sp1[1], nfd);
        close(nfd);
        int prc = prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
        int perr = (prc < 0) ? errno : 0;
        int s = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in lo = {0};
        lo.sin_family = AF_INET;
        lo.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        lo.sin_port = htons((uint16_t)proxy_port);
        int crc = connect(s, (struct sockaddr *)&lo, sizeof(lo));
        int cerr = (crc < 0) ? errno : 0;
        close(s);
        int rep[2] = {perr, cerr};
        (void)write(sp1[1], rep, sizeof(rep));
        close(sp1[1]);
        _exit(0);
    }
    close(sp1[1]);
    int nfd1 = recv_fd(sp1[0]);
    int vm_err_6a = 0, pidfd_err_6a = 0;
    struct seccomp_notif req1 = {0};
    struct seccomp_notif_resp resp1 = {0};
    if (ioctl(nfd1, SECCOMP_IOCTL_NOTIF_RECV, &req1) == 0) {
        resp1.id = req1.id;
        struct sockaddr_in dst = {0};
        struct iovec loc = {.iov_base = &dst, .iov_len = sizeof(dst)};
        struct iovec rem = {.iov_base = (void *)(uintptr_t)req1.data.args[1], .iov_len = sizeof(dst)};
        ssize_t nr = process_vm_readv(req1.pid, &loc, 1, &rem, 1, 0);
        if (nr < 0) vm_err_6a = errno;
        int pfd = (int)syscall(SYS_pidfd_open, req1.pid, 0);
        int dup_fd = (pfd >= 0) ? (int)syscall(SYS_pidfd_getfd, pfd, (int)req1.data.args[0], 0) : -1;
        if (dup_fd < 0) pidfd_err_6a = errno;
        if (dup_fd >= 0) close(dup_fd);
        if (pfd >= 0) close(pfd);
        /* Fail-closed whenever either inspection or fd-dup fails */
        if (nr != (ssize_t)sizeof(dst) || dup_fd < 0) {
            resp1.error = -EPERM;
        } else {
            resp1.error = 0;
        }
        (void)ioctl(nfd1, SECCOMP_IOCTL_NOTIF_SEND, &resp1);
    }
    int rep6a[2] = {-1, -1};
    (void)read(sp1[0], rep6a, sizeof(rep6a));
    int st1 = 0;
    waitpid(p1, &st1, 0);
    close(nfd1);
    close(sp1[0]);

    /* 6b: Full filter blocking prctl(PR_SET_DUMPABLE, !=1) with EPERM ->
       child cannot disable dumpable, so parent process_vm_readv + pidfd_getfd stay working! */
    int sp2[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, sp2);
    pid_t p2 = fork();
    if (p2 == 0) {
        close(sp2[0]);
        int nfd = install_full_net_and_prctl_filter();
        if (nfd < 0) _exit(90);
        (void)write(sp2[1], &nfd, sizeof(nfd));
        char ack = 0;
        (void)read(sp2[1], &ack, 1);
        close(nfd);
        int prc = prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
        int perr = (prc < 0) ? errno : 0;
        int s = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in lo = {0};
        lo.sin_family = AF_INET;
        lo.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        lo.sin_port = htons((uint16_t)proxy_port);
        int crc = connect(s, (struct sockaddr *)&lo, sizeof(lo));
        int cerr = (crc < 0) ? errno : 0;
        int echo_ok = 0;
        if (crc == 0) {
            const char *msg = "HELLO_6B";
            char rbuf[16] = {0};
            if (write(s, msg, 8) == 8 && read(s, rbuf, 8) == 8 && memcmp(rbuf, msg, 8) == 0)
                echo_ok = 1;
        }
        close(s);
        int rep[3] = {perr, cerr, echo_ok};
        (void)write(sp2[1], rep, sizeof(rep));
        close(sp2[1]);
        _exit(0);
    }
    close(sp2[1]);
    int nfd2 = recv_fd_via_pidfd(p2, sp2[0]);
    int vm_err_6b = 0, pidfd_err_6b = 0;
    struct seccomp_notif req2 = {0};
    struct seccomp_notif_resp resp2 = {0};
    if (ioctl(nfd2, SECCOMP_IOCTL_NOTIF_RECV, &req2) == 0) {
        resp2.id = req2.id;
        struct sockaddr_in dst = {0};
        struct iovec loc = {.iov_base = &dst, .iov_len = sizeof(dst)};
        struct iovec rem = {.iov_base = (void *)(uintptr_t)req2.data.args[1], .iov_len = sizeof(dst)};
        ssize_t nr = process_vm_readv(req2.pid, &loc, 1, &rem, 1, 0);
        if (nr < 0) vm_err_6b = errno;
        int pfd = (int)syscall(SYS_pidfd_open, req2.pid, 0);
        int dup_fd = (pfd >= 0) ? (int)syscall(SYS_pidfd_getfd, pfd, (int)req2.data.args[0], 0) : -1;
        if (dup_fd < 0) pidfd_err_6b = errno;
        if (nr == (ssize_t)sizeof(dst) && dup_fd >= 0 &&
            dst.sin_family == AF_INET && dst.sin_addr.s_addr == htonl(INADDR_LOOPBACK) &&
            ntohs(dst.sin_port) == proxy_port) {
            int crc = connect(dup_fd, (struct sockaddr *)&dst, sizeof(dst));
            resp2.error = (crc < 0) ? -errno : 0;
        } else {
            resp2.error = -EPERM;
        }
        if (dup_fd >= 0) close(dup_fd);
        if (pfd >= 0) close(pfd);
        (void)ioctl(nfd2, SECCOMP_IOCTL_NOTIF_SEND, &resp2);
    }
    int rep6b[3] = {-1, -1, 0};
    (void)read(sp2[0], rep6b, sizeof(rep6b));
    int st2 = 0;
    waitpid(p2, &st2, 0);
    close(nfd2);
    close(sp2[0]);

    printf("  \"prctl_dumpable_t1_defense\": {"
           "\"unblocked_prctl_errno\": %d, \"parent_vm_readv_errno_after_dumpable0\": %d, "
           "\"parent_pidfd_getfd_errno_after_dumpable0\": %d, \"fail_closed_child_connect_errno\": %d, "
           "\"seccomp_blocked_prctl_errno\": %d, \"after_block_vm_readv_errno\": %d, "
           "\"after_block_pidfd_getfd_errno\": %d, \"after_block_echo_ok\": %s}",
           rep6a[0], vm_err_6a, pidfd_err_6a, rep6a[1],
           rep6b[0], vm_err_6b, pidfd_err_6b, rep6b[2] ? "true" : "false");
}

/* Test 7: UDP sendto & TCP Fast Open (MSG_FASTOPEN) bypass under connect-only vs. 5-syscall trap */
static void run_udp_tfo_5syscall_test(int proxy_port) {
    /* Create local UDP sink & a second local TCP sink on another port */
    int udp_srv = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    struct sockaddr_in uaddr = {0};
    uaddr.sin_family = AF_INET;
    uaddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    uaddr.sin_port = 0;
    bind(udp_srv, (struct sockaddr *)&uaddr, sizeof(uaddr));
    socklen_t ulen = sizeof(uaddr);
    getsockname(udp_srv, (struct sockaddr *)&uaddr, &ulen);
    int udp_port = ntohs(uaddr.sin_port);

    int other_tcp_port = 0;
    pthread_t other_th;
    int other_srv = start_local_echo(&other_tcp_port, &other_th);

    /* 7a: connect-only unotify + Landlock(proxy_port) -> demonstrate UDP & TFO gaps! */
    int sp1[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, sp1);
    pid_t p1 = fork();
    if (p1 == 0) {
        close(sp1[0]);
        struct landlock_ruleset_attr attr = {
            .handled_access_net = LANDLOCK_ACCESS_NET_CONNECT_TCP,
        };
        int rfd = (int)syscall(SYS_landlock_create_ruleset, &attr, sizeof(attr), 0);
        struct landlock_net_port_attr rule = {
            .allowed_access = LANDLOCK_ACCESS_NET_CONNECT_TCP,
            .port = (uint64_t)proxy_port,
        };
        syscall(SYS_landlock_add_rule, rfd, LANDLOCK_RULE_NET_PORT, &rule, 0);
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        syscall(SYS_landlock_restrict_self, rfd, 0);
        close(rfd);

        int nfd = install_unotify_filter(SYS_connect);
        send_fd(sp1[1], nfd);
        close(nfd);

        /* 7a-1: UDP sendto without connect */
        int us = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in ud = {0};
        ud.sin_family = AF_INET;
        ud.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        ud.sin_port = htons((uint16_t)udp_port);
        ssize_t urc = sendto(us, "UDP_LEAK", 8, 0, (struct sockaddr *)&ud, sizeof(ud));
        int uerr = (urc < 0) ? errno : 0;
        close(us);

        /* 7a-2: TCP Fast Open sendto(MSG_FASTOPEN) to OTHER port (does Landlock stop it?) */
        int ts1 = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in toth = {0};
        toth.sin_family = AF_INET;
        toth.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        toth.sin_port = htons((uint16_t)other_tcp_port);
        ssize_t trc1 = sendto(ts1, "TFO_OTH", 7, MSG_FASTOPEN, (struct sockaddr *)&toth, sizeof(toth));
        int terr1 = (trc1 < 0) ? errno : 0;
        close(ts1);

        /* 7a-3: TCP Fast Open sendto(MSG_FASTOPEN) to proxy_port (bypasses connect-only unotify!) */
        int ts2 = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in tprx = {0};
        tprx.sin_family = AF_INET;
        tprx.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        tprx.sin_port = htons((uint16_t)proxy_port);
        ssize_t trc2 = sendto(ts2, "TFO_PRX", 7, MSG_FASTOPEN, (struct sockaddr *)&tprx, sizeof(tprx));
        int terr2 = (trc2 < 0) ? errno : 0;
        int tfo_echo_ok = 0;
        if (trc2 == 7) {
            char rb[16] = {0};
            if (read(ts2, rb, 7) == 7 && memcmp(rb, "TFO_PRX", 7) == 0) tfo_echo_ok = 1;
        }
        close(ts2);

        int rep[5] = {(int)urc, uerr, terr1, terr2, tfo_echo_ok};
        (void)write(sp1[1], rep, sizeof(rep));
        close(sp1[1]);
        _exit(0);
    }
    close(sp1[1]);
    int nfd1 = recv_fd(sp1[0]);
    /* Notice: we wait for child to finish; if connect-only unotify is never hit, RECV never fires! */
    int rep7a[5] = {0};
    (void)read(sp1[0], rep7a, sizeof(rep7a));
    int st1 = 0;
    waitpid(p1, &st1, 0);
    close(nfd1);
    close(sp1[0]);

    char ubuf[32] = {0};
    ssize_t u_leaked_7a = recvfrom(udp_srv, ubuf, sizeof(ubuf), 0, NULL, NULL);
    if (u_leaked_7a < 0) u_leaked_7a = 0;

    /* 7b: Full 5-syscall unotify filter (connect, bind, sendmsg, sendmmsg, sendto[addr!=0|TFO])
       Verify UDP sendto, UDP sendmsg, TCP MSG_FASTOPEN, bind ALL trapped -> EPERM,
       while normal connected send() stays fast-path (0 extra unotify events) & echoes cleanly! */
    int sp2[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, sp2);
    pid_t p2 = fork();
    if (p2 == 0) {
        close(sp2[0]);
        struct landlock_ruleset_attr attr = {
            .handled_access_net = LANDLOCK_ACCESS_NET_CONNECT_TCP,
        };
        int rfd = (int)syscall(SYS_landlock_create_ruleset, &attr, sizeof(attr), 0);
        struct landlock_net_port_attr rule = {
            .allowed_access = LANDLOCK_ACCESS_NET_CONNECT_TCP,
            .port = (uint64_t)proxy_port,
        };
        syscall(SYS_landlock_add_rule, rfd, LANDLOCK_RULE_NET_PORT, &rule, 0);
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        syscall(SYS_landlock_restrict_self, rfd, 0);
        close(rfd);

        int nfd = install_full_net_and_prctl_filter();
        if (nfd < 0) _exit(90);
        (void)write(sp2[1], &nfd, sizeof(nfd));
        char ack = 0;
        (void)read(sp2[1], &ack, 1);
        close(nfd);

        /* 1. UDP sendto -> must EPERM */
        int us = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in ud = {0};
        ud.sin_family = AF_INET;
        ud.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        ud.sin_port = htons((uint16_t)udp_port);
        int e_udp_sendto = (sendto(us, "UDP_BLK", 7, 0, (struct sockaddr *)&ud, sizeof(ud)) < 0) ? errno : 0;

        /* 2. UDP sendmsg -> must EPERM */
        char sbuf[8] = "MSG_BLK";
        struct iovec iov = {.iov_base = sbuf, .iov_len = 7};
        struct msghdr mh = {0};
        mh.msg_name = &ud;
        mh.msg_namelen = sizeof(ud);
        mh.msg_iov = &iov;
        mh.msg_iovlen = 1;
        int e_udp_sendmsg = (sendmsg(us, &mh, 0) < 0) ? errno : 0;
        close(us);

        /* 3. TCP Fast Open sendto(MSG_FASTOPEN) to proxy_port -> must EPERM */
        int ts = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in tprx = {0};
        tprx.sin_family = AF_INET;
        tprx.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        tprx.sin_port = htons((uint16_t)proxy_port);
        int e_tfo = (sendto(ts, "TFO_BLK", 7, MSG_FASTOPEN, (struct sockaddr *)&tprx, sizeof(tprx)) < 0) ? errno : 0;
        close(ts);

        /* 4. bind() -> must EPERM */
        int bs = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in baddr = {0};
        baddr.sin_family = AF_INET;
        baddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        baddr.sin_port = 0;
        int e_bind = (bind(bs, (struct sockaddr *)&baddr, sizeof(baddr)) < 0) ? errno : 0;
        close(bs);

        /* 5. Legitimate connect() to 127.0.0.1:proxy_port + connected send() -> must succeed! */
        int cs = socket(AF_INET, SOCK_STREAM, 0);
        int crc = connect(cs, (struct sockaddr *)&tprx, sizeof(tprx));
        int conn_send_ok = 0;
        if (crc == 0) {
            const char *okm = "HELLO_7B";
            char rb[16] = {0};
            if (send(cs, okm, 8, 0) == 8 && recv(cs, rb, 8, 0) == 8 && memcmp(rb, okm, 8) == 0)
                conn_send_ok = 1;
        }
        close(cs);

        int rep[5] = {e_udp_sendto, e_udp_sendmsg, e_tfo, e_bind, conn_send_ok};
        (void)write(sp2[1], rep, sizeof(rep));
        close(sp2[1]);
        _exit(0);
    }
    close(sp2[1]);
    int nfd2 = recv_fd_via_pidfd(p2, sp2[0]);
    int trapped_events = 0;
    int trapped_sendto = 0, trapped_sendmsg = 0, trapped_bind = 0, trapped_connect = 0;
    while (1) {
        struct pollfd pfd = {.fd = nfd2, .events = POLLIN};
        int pr = poll(&pfd, 1, 500);
        if (pr <= 0) break;
        if (!(pfd.revents & POLLIN)) break;
        struct seccomp_notif req = {0};
        struct seccomp_notif_resp resp = {0};
        if (ioctl(nfd2, SECCOMP_IOCTL_NOTIF_RECV, &req) < 0) break;
        resp.id = req.id;
        trapped_events++;
        if (req.data.nr == SYS_connect) {
            trapped_connect++;
            struct sockaddr_in dst = {0};
            struct iovec loc = {.iov_base = &dst, .iov_len = sizeof(dst)};
            struct iovec rem = {.iov_base = (void *)(uintptr_t)req.data.args[1], .iov_len = sizeof(dst)};
            ssize_t nr = process_vm_readv(req.pid, &loc, 1, &rem, 1, 0);
            int pfd_t = (int)syscall(SYS_pidfd_open, req.pid, 0);
            int dup_fd = (pfd_t >= 0) ? (int)syscall(SYS_pidfd_getfd, pfd_t, (int)req.data.args[0], 0) : -1;
            if (nr == (ssize_t)sizeof(dst) && dup_fd >= 0 &&
                dst.sin_family == AF_INET && dst.sin_addr.s_addr == htonl(INADDR_LOOPBACK) &&
                ntohs(dst.sin_port) == proxy_port) {
                int crc = connect(dup_fd, (struct sockaddr *)&dst, sizeof(dst));
                resp.error = (crc < 0) ? -errno : 0;
            } else {
                resp.error = -EPERM;
            }
            if (dup_fd >= 0) close(dup_fd);
            if (pfd_t >= 0) close(pfd_t);
        } else {
            if (req.data.nr == SYS_sendto) trapped_sendto++;
            else if (req.data.nr == SYS_sendmsg) trapped_sendmsg++;
            else if (req.data.nr == SYS_bind) trapped_bind++;
            resp.error = -EPERM;
        }
        (void)ioctl(nfd2, SECCOMP_IOCTL_NOTIF_SEND, &resp);
    }
    int rep7b[5] = {-1, -1, -1, -1, 0};
    (void)read(sp2[0], rep7b, sizeof(rep7b));
    int st2 = 0;
    waitpid(p2, &st2, 0);
    close(nfd2);
    close(sp2[0]);

    ssize_t u_leaked_7b = recvfrom(udp_srv, ubuf, sizeof(ubuf), 0, NULL, NULL);
    if (u_leaked_7b < 0) u_leaked_7b = 0;

    close(udp_srv);
    /* Wait: g_echo_stop is shared with main's echo server, so stop other_srv cleanly via shutdown/close after loop?
       We won't set g_echo_stop yet; just cancel other_th cleanly after closing other_srv. */
    pthread_cancel(other_th);
    pthread_join(other_th, NULL);
    close(other_srv);

    printf("  \"udp_tfo_5syscall_audit\": {"
           "\"connect_only_udp_sendto_rc\": %d, \"connect_only_udp_bytes_leaked\": %zd, "
           "\"connect_only_tfo_other_port_errno\": %d, \"connect_only_tfo_proxy_port_errno\": %d, "
           "\"connect_only_tfo_proxy_port_echo_bypass\": %s, "
           "\"full_5syscall_udp_sendto_errno\": %d, \"full_5syscall_udp_sendmsg_errno\": %d, "
           "\"full_5syscall_tfo_errno\": %d, \"full_5syscall_bind_errno\": %d, "
           "\"full_5syscall_udp_bytes_leaked\": %zd, \"full_5syscall_connected_send_ok\": %s, "
           "\"full_5syscall_trapped_counts\": {\"total\": %d, \"connect\": %d, \"sendto\": %d, \"sendmsg\": %d, \"bind\": %d}}",
           rep7a[0], u_leaked_7a, rep7a[2], rep7a[3], rep7a[4] ? "true" : "false",
           rep7b[0], rep7b[1], rep7b[2], rep7b[3], u_leaked_7b, rep7b[4] ? "true" : "false",
           trapped_events, trapped_connect, trapped_sendto, trapped_sendmsg, trapped_bind);
}

int main(void) {
    struct utsname uts;
    uname(&uts);
    char yama[64], apparmor[64], aa_prof[128], cap_eff[64];
    read_file_line("/proc/sys/kernel/yama/ptrace_scope", yama, sizeof(yama));
    read_file_line("/sys/module/apparmor/parameters/enabled", apparmor, sizeof(apparmor));
    read_file_line("/proc/self/attr/current", aa_prof, sizeof(aa_prof));
    read_cap_eff(cap_eff, sizeof(cap_eff));
    int ll_abi = (int)syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);

    int proxy_port = 0;
    pthread_t echo_th;
    int srv = start_local_echo(&proxy_port, &echo_th);

    printf("{\n");
    printf("  \"host_env\": {\"kernel\": \"%s\", \"uid\": %u, \"euid\": %u, \"cap_eff\": \"%s\", "
           "\"yama_ptrace_scope\": \"%s\", \"apparmor_enabled\": \"%s\", \"apparmor_profile\": \"%s\", \"landlock_abi\": %d},\n",
           uts.release, getuid(), geteuid(), cap_eff, yama, apparmor, aa_prof, ll_abi);
    run_connect_test(proxy_port, 0, "parent_pidfd_getfd_connect"); printf(",\n");
    run_sibling_pidfd_test(); printf(",\n");
    run_connect_test(proxy_port, 1, "addfd_setfd_fallback_connect"); printf(",\n");
    run_landlock_dst_ip_test(proxy_port); printf(",\n");
    run_resolv_conf_inject_test(); printf(",\n");
    run_prctl_dumpable_test(proxy_port); printf(",\n");
    run_udp_tfo_5syscall_test(proxy_port); printf("\n");
    printf("}\n");

    g_echo_stop = 1;
    pthread_join(echo_th, NULL);
    close(srv);
    return 0;
}
