#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/landlock.h>
#include <linux/seccomp.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

/*
 * Stage 2 Production Unprivileged Landlock ABI 8 + Zero-CONTINUE seccomp Supervisor
 *
 * Upgrades over Stage 1C:
 *   - Strict all-or-nothing OPEN parsing:
 *       * MAX_MAPS/MAX_ALLOWS raised to 128, CTRL_BUF_SZ = 16384.
 *       * Rejects truncated lines (`ERR line_too_long`), unknown mode (`ERR bad_mode`),
 *         malformed ip:port (`ERR bad_target`), or overflow (`ERR target_overflow`)
 *         without mutating live state!
 *   - Clean subreaper descendant cleanup on normal exit (walks /proc/<self>/task/<tid>/children
 *     recursively and SIGKILLs any reparented grandchildren before _exit!).
 *   - Retains all Stage 1C hardening: io_uring EPERM, pure-register SYS_socket/SYS_socketpair
 *     BPF allowlist, zero SECCOMP_USER_NOTIF_FLAG_CONTINUE, PR_SET_DUMPABLE guard,
 *     PR_SET_PDEATHSIG(SIGKILL), monotonic epoch guard.
 */

#ifndef MSG_FASTOPEN
#define MSG_FASTOPEN 0x20000000
#endif

#ifndef SYS_io_uring_setup
#define SYS_io_uring_setup    425
#define SYS_io_uring_enter    426
#define SYS_io_uring_register 427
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

#define ACCESS_FS_RO ( \
    LANDLOCK_ACCESS_FS_EXECUTE | \
    LANDLOCK_ACCESS_FS_READ_FILE | \
    LANDLOCK_ACCESS_FS_READ_DIR)

#define ACCESS_FS_RW ( \
    ACCESS_FS_RO | \
    LANDLOCK_ACCESS_FS_WRITE_FILE | \
    LANDLOCK_ACCESS_FS_REMOVE_DIR | \
    LANDLOCK_ACCESS_FS_REMOVE_FILE | \
    LANDLOCK_ACCESS_FS_MAKE_CHAR | \
    LANDLOCK_ACCESS_FS_MAKE_DIR | \
    LANDLOCK_ACCESS_FS_MAKE_REG | \
    LANDLOCK_ACCESS_FS_MAKE_SOCK | \
    LANDLOCK_ACCESS_FS_MAKE_FIFO | \
    LANDLOCK_ACCESS_FS_MAKE_BLOCK | \
    LANDLOCK_ACCESS_FS_MAKE_SYM | \
    LANDLOCK_ACCESS_FS_REFER | \
    LANDLOCK_ACCESS_FS_TRUNCATE)

#define ACCESS_FILE_RO (LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE)
#define ACCESS_FILE_RW (ACCESS_FILE_RO | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_TRUNCATE)

#define MAX_MAPS 128
#define MAX_ALLOWS 128
#define CTRL_BUF_SZ 16384

typedef struct {
    char     dst_ip[64];
    uint16_t dst_port;
    uint16_t proxy_port;
} proxy_map_t;

typedef struct {
    char     ip[64];
    uint16_t port;
} allow_target_t;

static struct {
    int            ctrl_fd;
    pid_t          child_pid;
    int            n_maps;
    proxy_map_t    maps[MAX_MAPS];

    pthread_mutex_t mu;
    pthread_cond_t  drain_cv;
    uint64_t        epoch;
    int             net_open;
    int             n_allows;
    allow_target_t  allows[MAX_ALLOWS];
    int             in_flight_notif;
    int             fault_open_error;
    int             stop;

    /* Audit counters */
    uint64_t cnt_close_drains;
    uint64_t cnt_stale_open_rejected;
    uint64_t cnt_bad_open_rejected;
    uint64_t cnt_connect_allow_proxied;
    uint64_t cnt_connect_deny_policy;
    uint64_t cnt_connect_deny_unmapped;
    uint64_t cnt_connect_deny_unix;
    uint64_t cnt_bind_deny;
    uint64_t cnt_sendmsg_unotify;
} g = {
    .ctrl_fd = -1,
    .child_pid = -1,
    .mu = PTHREAD_MUTEX_INITIALIZER,
    .drain_cv = PTHREAD_COND_INITIALIZER,
    .epoch = 1,
};

static int write_all(int fd, const char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static int parse_u64_strict(const char *s, uint64_t *out) {
    if (!s || *s == '\0' || *s == '-') return -1;
    char *end = NULL;
    errno = 0;
    unsigned long long v = strtoull(s, &end, 10);
    if (errno != 0 || !end || *end != '\0') return -1;
    *out = (uint64_t)v;
    return 0;
}

static void kill_descendants_recursive(pid_t root_pid, int depth) {
    if (root_pid <= 1 || depth > 8) return;
    char task_dir[128];
    snprintf(task_dir, sizeof(task_dir), "/proc/%d/task", (int)root_pid);
    DIR *dp = opendir(task_dir);
    if (!dp) return;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        char cpath[512];
        snprintf(cpath, sizeof(cpath), "/proc/%d/task/%s/children", (int)root_pid, de->d_name);
        FILE *cf = fopen(cpath, "r");
        if (!cf) continue;
        int cpid = 0;
        while (fscanf(cf, "%d", &cpid) == 1) {
            if (cpid > 1 && cpid != (int)getpid()) {
                kill_descendants_recursive((pid_t)cpid, depth + 1);
                kill((pid_t)cpid, SIGKILL);
            }
        }
        fclose(cf);
    }
    closedir(dp);
}

static int recv_fd_via_pidfd(pid_t child_pid, int sp_fd) {
    int child_fd = -1;
    if (read(sp_fd, &child_fd, sizeof(child_fd)) != (ssize_t)sizeof(child_fd)) return -1;
    int pfd = (int)syscall(SYS_pidfd_open, child_pid, 0);
    int dup_fd = (pfd >= 0) ? (int)syscall(SYS_pidfd_getfd, pfd, child_fd, 0) : -1;
    if (pfd >= 0) close(pfd);
    return dup_fd;
}

static int add_path_rule(int ruleset_fd, const char *path, int is_rw, uint64_t handled_fs) {
    int fd = open(path, O_PATH | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT) return 0;
        fprintf(stderr, "[s2_net_supervisor] open(%s): %s\n", path, strerror(errno));
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) < 0) {
        close(fd);
        return -1;
    }
    uint64_t mask = S_ISDIR(st.st_mode)
                        ? ((is_rw ? ACCESS_FS_RW : ACCESS_FS_RO) & handled_fs)
                        : ((is_rw ? ACCESS_FILE_RW : ACCESS_FILE_RO) & handled_fs);
    struct landlock_path_beneath_attr rule = {
        .allowed_access = mask,
        .parent_fd = fd,
    };
    int rc = (int)syscall(SYS_landlock_add_rule, ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &rule, 0);
    if (rc < 0) {
        fprintf(stderr, "[s2_net_supervisor] add_path_rule(%s): %s\n", path, strerror(errno));
    }
    close(fd);
    return rc;
}

static int apply_landlock(const char **ro_paths, int n_ro, const char **rw_paths, int n_rw) {
    int abi = (int)syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 6) {
        fprintf(stderr, "[s2_net_supervisor] fail-closed: Landlock ABI %d < 6\n", abi);
        return -1;
    }
    uint64_t handled_fs = ACCESS_FS_RW;
    uint64_t handled_net = LANDLOCK_ACCESS_NET_CONNECT_TCP | LANDLOCK_ACCESS_NET_BIND_TCP;
    uint64_t scoped = LANDLOCK_SCOPE_SIGNAL | LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET;

    struct landlock_ruleset_attr attr = {
        .handled_access_fs = handled_fs,
        .handled_access_net = handled_net,
        .scoped = scoped,
    };
    int rfd = (int)syscall(SYS_landlock_create_ruleset, &attr, sizeof(attr), 0);
    if (rfd < 0) {
        perror("[s2_net_supervisor] landlock_create_ruleset");
        return -1;
    }
    for (int i = 0; i < n_ro; i++) {
        if (add_path_rule(rfd, ro_paths[i], 0, handled_fs) < 0) { close(rfd); return -1; }
    }
    for (int i = 0; i < n_rw; i++) {
        if (add_path_rule(rfd, rw_paths[i], 1, handled_fs) < 0) { close(rfd); return -1; }
    }
    for (int i = 0; i < g.n_maps; i++) {
        struct landlock_net_port_attr nrule = {
            .allowed_access = LANDLOCK_ACCESS_NET_CONNECT_TCP,
            .port = (uint64_t)g.maps[i].proxy_port,
        };
        if (syscall(SYS_landlock_add_rule, rfd, LANDLOCK_RULE_NET_PORT, &nrule, 0) < 0) {
            perror("[s2_net_supervisor] add_net_rule");
            close(rfd);
            return -1;
        }
    }
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) {
        perror("[s2_net_supervisor] PR_SET_NO_NEW_PRIVS");
        close(rfd);
        return -1;
    }
    if (syscall(SYS_landlock_restrict_self, rfd, 0) < 0) {
        perror("[s2_net_supervisor] landlock_restrict_self");
        close(rfd);
        return -1;
    }
    close(rfd);
    return 0;
}

static int install_hardened_bpf_filter(void) {
    struct sock_filter filter[] = {
        /* 00 */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, arch))),
#if defined(__x86_64__)
        /* 01 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
#elif defined(__aarch64__)
        /* 01 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 1, 0),
#endif
        /* 02 */ BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        /* 03 */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, nr))),
        /* 04 */ BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000, 0, 1),
        /* 05 */ BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),

        /* Block io_uring completely (-> 55) */
        /* 06 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SYS_io_uring_setup,    48, 0),
        /* 07 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SYS_io_uring_enter,    47, 0),
        /* 08 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SYS_io_uring_register, 46, 0),

        /* unotify traps: ONLY connect & bind (-> 56) */
        /* 09 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SYS_connect,           46, 0),
        /* 10 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SYS_bind,              45, 0),

        /* Pure-register BPF dispatch */
        /* 11 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SYS_socketpair,         6, 0),
        /* 12 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SYS_socket,             7, 0),
        /* 13 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SYS_sendmsg,           23, 0),
        /* 14 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SYS_sendmmsg,          24, 0),
        /* 15 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SYS_sendto,            25, 0),
        /* 16 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SYS_prctl,             34, 0),
        /* 17 */ BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),

        /* lbl_socketpair (18..19) */
        /* 18 */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, args[0]))),
        /* 19 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_UNIX, 11, 35),

        /* lbl_socket (20..24) */
        /* 20 */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, args[0]))),
        /* 21 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_INET,  3, 0),
        /* 22 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_INET6, 2, 0),
        /* 23 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_UNIX,  7, 0),
        /* 24 */ BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),

        /* socket_inet (25..30) */
        /* 25 */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, args[1]))),
        /* 26 */ BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 0x0f),
        /* 27 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SOCK_STREAM, 0, 27),
        /* 28 */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, args[2]))),
        /* 29 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0,           27, 0),
        /* 30 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, IPPROTO_TCP, 26, 24),

        /* socket_unix (31..36) */
        /* 31 */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, args[1]))),
        /* 32 */ BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 0x0f),
        /* 33 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SOCK_STREAM,    1, 0),
        /* 34 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SOCK_SEQPACKET, 0, 20),
        /* 35 */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, args[2]))),
        /* 36 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 20, 18),

        /* lbl_sendmsg (37..38) */
        /* 37 */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, args[2]))),
        /* 38 */ BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, MSG_FASTOPEN, 16, 18),

        /* lbl_sendmmsg (39..40) */
        /* 39 */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, args[3]))),
        /* 40 */ BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, MSG_FASTOPEN, 14, 16),

        /* lbl_sendto (41..50) */
        /* 41 */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, args[4]))),
        /* 42 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 12),
        /* 43 */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, args[4]) + 4)),
        /* 44 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 10),
        /* 45 */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, args[5]))),
        /* 46 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0,  8),
        /* 47 */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, args[5]) + 4)),
        /* 48 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0,  6),
        /* 49 */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, args[3]))),
        /* 50 */ BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, MSG_FASTOPEN, 4, 6),

        /* lbl_prctl (51..54) */
        /* 51 */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, args[0]))),
        /* 52 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PR_SET_DUMPABLE, 0, 4),
        /* 53 */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, args[1]))),
        /* 54 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 1, 2, 0),

        /* Terminal slots (55..57) */
        /* 55 */ BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
        /* 56 */ BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
        /* 57 */ BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog = {
        .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
        .filter = filter,
    };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) return -1;
    return (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER,
                        SECCOMP_FILTER_FLAG_NEW_LISTENER, &prog);
}

static int parse_ip_port(const char *s, char ip_out[64], uint16_t *port_out) {
    if (!s) return -1;
    const char *colon = strrchr(s, ':');
    if (!colon) return -1;
    size_t iplen = (size_t)(colon - s);
    if (iplen == 0 || iplen >= 64) return -1;
    memcpy(ip_out, s, iplen);
    ip_out[iplen] = '\0';
    uint64_t p = 0;
    if (parse_u64_strict(colon + 1, &p) < 0 || p == 0 || p > 65535) return -1;
    /* Verify IP parses cleanly as IPv4 or IPv6 */
    struct in_addr a4;
    struct in6_addr a6;
    if (inet_pton(AF_INET, ip_out, &a4) != 1 && inet_pton(AF_INET6, ip_out, &a6) != 1) {
        return -1;
    }
    *port_out = (uint16_t)p;
    return 0;
}

static int lookup_proxy_port_locked(const char *ip, uint16_t port) {
    for (int i = 0; i < g.n_maps; i++) {
        if (g.maps[i].dst_port == port && strcmp(g.maps[i].dst_ip, ip) == 0) {
            return (int)g.maps[i].proxy_port;
        }
    }
    return -1;
}

static int is_target_allowed_locked(const char *ip, uint16_t port) {
    if (!g.net_open) return 0;
    for (int i = 0; i < g.n_allows; i++) {
        if (g.allows[i].port == port && strcmp(g.allows[i].ip, ip) == 0) {
            return 1;
        }
    }
    return 0;
}

static void *ctrl_thread_fn(void *arg) {
    (void)arg;
    FILE *fp = fdopen(g.ctrl_fd, "r");
    if (!fp) return NULL;

    char ready[128];
    snprintf(ready, sizeof(ready), "READY pid=%d child_pid=%d\n", (int)getpid(), (int)g.child_pid);
    if (write_all(g.ctrl_fd, ready, strlen(ready)) < 0) {
        fclose(fp);
        return NULL;
    }

    char buf[CTRL_BUF_SZ];
    while (!g.stop && fgets(buf, sizeof(buf), fp) != NULL) {
        size_t n = strlen(buf);
        if (n == sizeof(buf) - 1 && buf[n - 1] != '\n') {
            int ch;
            while ((ch = fgetc(fp)) != EOF && ch != '\n') {}
            pthread_mutex_lock(&g.mu);
            g.cnt_bad_open_rejected++;
            pthread_mutex_unlock(&g.mu);
            const char *err_msg = "ERR line_too_long\n";
            if (write_all(g.ctrl_fd, err_msg, strlen(err_msg)) < 0) break;
            continue;
        }
        while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) buf[--n] = '\0';
        if (n == 0) continue;

        char resp[1536];
        if (strncmp(buf, "OPEN ", 5) == 0) {
            char *sp = NULL;
            (void)strtok_r(buf, " ", &sp);
            char *tok_ep = strtok_r(NULL, " ", &sp);
            char *tok_mode = strtok_r(NULL, " ", &sp);
            uint64_t new_ep = 0;
            int mode_ok = tok_mode && (strcmp(tok_mode, "NET_ALLOW") == 0 || strcmp(tok_mode, "NET_DENY") == 0);
            if (parse_u64_strict(tok_ep, &new_ep) < 0 || !mode_ok) {
                pthread_mutex_lock(&g.mu);
                g.cnt_bad_open_rejected++;
                pthread_mutex_unlock(&g.mu);
                snprintf(resp, sizeof(resp), "ERR bad_open_header\n");
            } else {
                int open_flag = (strcmp(tok_mode, "NET_ALLOW") == 0) ? 1 : 0;
                allow_target_t tmp[MAX_ALLOWS];
                int na = 0;
                int parse_err = 0;
                const char *err_tag = "bad_target";
                char *tok = NULL;
                while ((tok = strtok_r(NULL, " ", &sp)) != NULL) {
                    if (!open_flag) {
                        parse_err = 1;
                        err_tag = "unexpected_targets_in_deny";
                        break;
                    }
                    if (na >= MAX_ALLOWS) {
                        parse_err = 1;
                        err_tag = "target_overflow";
                        break;
                    }
                    if (parse_ip_port(tok, tmp[na].ip, &tmp[na].port) < 0) {
                        parse_err = 1;
                        err_tag = "bad_target";
                        break;
                    }
                    na++;
                }
                if (parse_err) {
                    pthread_mutex_lock(&g.mu);
                    g.cnt_bad_open_rejected++;
                    pthread_mutex_unlock(&g.mu);
                    snprintf(resp, sizeof(resp), "ERR %s\n", err_tag);
                } else {
                    pthread_mutex_lock(&g.mu);
                    if (g.fault_open_error) {
                        pthread_mutex_unlock(&g.mu);
                        snprintf(resp, sizeof(resp), "ERR injected_netsup_open_error\n");
                    } else if (new_ep <= g.epoch) {
                        g.cnt_stale_open_rejected++;
                        uint64_t cur = g.epoch;
                        pthread_mutex_unlock(&g.mu);
                        snprintf(resp, sizeof(resp), "ERR stale_epoch req=%llu cur=%llu\n",
                                 (unsigned long long)new_ep, (unsigned long long)cur);
                    } else {
                        g.epoch = new_ep;
                        g.net_open = open_flag;
                        g.n_allows = na;
                        if (na > 0) memcpy(g.allows, tmp, (size_t)na * sizeof(allow_target_t));
                        pthread_mutex_unlock(&g.mu);
                        snprintf(resp, sizeof(resp), "OK open epoch=%llu mode=%s targets=%d\n",
                                 (unsigned long long)new_ep, tok_mode, na);
                    }
                }
            }
        } else if (strncmp(buf, "CLOSE ", 6) == 0) {
            uint64_t new_ep = 0;
            if (parse_u64_strict(buf + 6, &new_ep) < 0) new_ep = 0;
            pthread_mutex_lock(&g.mu);
            if (new_ep > g.epoch) {
                g.epoch = new_ep;
            }
            g.net_open = 0;
            g.n_allows = 0;
            while (g.in_flight_notif > 0) {
                pthread_cond_wait(&g.drain_cv, &g.mu);
            }
            g.cnt_close_drains++;
            uint64_t eff_ep = g.epoch;
            pthread_mutex_unlock(&g.mu);
            snprintf(resp, sizeof(resp), "OK closed epoch=%llu drained=1\n", (unsigned long long)eff_ep);
        } else if (strncmp(buf, "SET_FAULT ", 10) == 0) {
            pthread_mutex_lock(&g.mu);
            g.fault_open_error = (strcmp(buf + 10, "open_error") == 0) ? 1 : 0;
            int fval = g.fault_open_error;
            pthread_mutex_unlock(&g.mu);
            snprintf(resp, sizeof(resp), "OK fault_open_error=%d\n", fval);
        } else if (strcmp(buf, "STATS") == 0) {
            pthread_mutex_lock(&g.mu);
            snprintf(resp, sizeof(resp),
                "{\"pid\":%d,\"child_pid\":%d,\"epoch\":%llu,\"net_open\":%d,\"n_allows\":%d,"
                "\"cnt_close_drains\":%llu,\"cnt_stale_open_rejected\":%llu,\"cnt_bad_open_rejected\":%llu,"
                "\"cnt_connect_allow_proxied\":%llu,\"cnt_connect_deny_policy\":%llu,"
                "\"cnt_connect_deny_unmapped\":%llu,\"cnt_connect_deny_unix\":%llu,"
                "\"cnt_bind_deny\":%llu,\"cnt_sendmsg_unotify\":%llu}\n",
                (int)getpid(), (int)g.child_pid, (unsigned long long)g.epoch, g.net_open, g.n_allows,
                (unsigned long long)g.cnt_close_drains, (unsigned long long)g.cnt_stale_open_rejected,
                (unsigned long long)g.cnt_bad_open_rejected,
                (unsigned long long)g.cnt_connect_allow_proxied, (unsigned long long)g.cnt_connect_deny_policy,
                (unsigned long long)g.cnt_connect_deny_unmapped, (unsigned long long)g.cnt_connect_deny_unix,
                (unsigned long long)g.cnt_bind_deny, (unsigned long long)g.cnt_sendmsg_unotify);
            pthread_mutex_unlock(&g.mu);
        } else {
            snprintf(resp, sizeof(resp), "ERR unknown\n");
        }
        if (write_all(g.ctrl_fd, resp, strlen(resp)) < 0) break;
    }

    pthread_mutex_lock(&g.mu);
    g.net_open = 0;
    g.n_allows = 0;
    g.stop = 1;
    pthread_mutex_unlock(&g.mu);
    kill_descendants_recursive(getpid(), 0);
    if (g.child_pid > 0) {
        kill(g.child_pid, SIGKILL);
    }
    fclose(fp);
    return NULL;
}

static int get_child_fd(pid_t pid, int child_fd) {
    int pfd = (int)syscall(SYS_pidfd_open, pid, 0);
    if (pfd < 0) return -1;
    int dup_fd = (int)syscall(SYS_pidfd_getfd, pfd, child_fd, 0);
    close(pfd);
    return dup_fd;
}

static void handle_notif(int nfd, struct seccomp_notif *req) {
    struct seccomp_notif_resp resp;
    memset(&resp, 0, sizeof(resp));
    resp.id = req->id;

    pthread_mutex_lock(&g.mu);
    g.in_flight_notif++;
    pthread_mutex_unlock(&g.mu);

    int nr = req->data.nr;

    if (nr == SYS_connect) {
        int child_sockfd = (int)req->data.args[0];
        void *rem_addr = (void *)(uintptr_t)req->data.args[1];
        size_t addrlen = (size_t)req->data.args[2];
        if (addrlen > sizeof(struct sockaddr_storage)) addrlen = sizeof(struct sockaddr_storage);

        struct sockaddr_storage ss;
        memset(&ss, 0, sizeof(ss));
        struct iovec loc = {.iov_base = &ss, .iov_len = addrlen};
        struct iovec rem = {.iov_base = rem_addr, .iov_len = addrlen};
        ssize_t rbytes = process_vm_readv(req->pid, &loc, 1, &rem, 1, 0);
        int valid = (ioctl(nfd, SECCOMP_IOCTL_NOTIF_ID_VALID, &req->id) == 0);

        if (rbytes < (ssize_t)sizeof(sa_family_t) || !valid) {
            resp.error = -EPERM;
        } else if (ss.ss_family == AF_UNIX) {
            pthread_mutex_lock(&g.mu);
            g.cnt_connect_deny_unix++;
            pthread_mutex_unlock(&g.mu);
            resp.error = -EPERM;
        } else if (ss.ss_family == AF_INET || ss.ss_family == AF_INET6) {
            char ip_str[64] = {0};
            uint16_t port = 0;
            if (ss.ss_family == AF_INET && rbytes >= (ssize_t)sizeof(struct sockaddr_in)) {
                struct sockaddr_in *sin = (struct sockaddr_in *)&ss;
                inet_ntop(AF_INET, &sin->sin_addr, ip_str, sizeof(ip_str));
                port = ntohs(sin->sin_port);
            } else if (ss.ss_family == AF_INET6 && rbytes >= (ssize_t)sizeof(struct sockaddr_in6)) {
                struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&ss;
                port = ntohs(sin6->sin6_port);
                if (IN6_IS_ADDR_LOOPBACK(&sin6->sin6_addr)) {
                    snprintf(ip_str, sizeof(ip_str), "127.0.0.1");
                } else if (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr)) {
                    struct in_addr v4;
                    memcpy(&v4, &sin6->sin6_addr.s6_addr[12], 4);
                    inet_ntop(AF_INET, &v4, ip_str, sizeof(ip_str));
                } else {
                    inet_ntop(AF_INET6, &sin6->sin6_addr, ip_str, sizeof(ip_str));
                }
            }

            pthread_mutex_lock(&g.mu);
            int allowed = is_target_allowed_locked(ip_str, port);
            int proxy_port = allowed ? lookup_proxy_port_locked(ip_str, port) : -1;
            if (!allowed) {
                g.cnt_connect_deny_policy++;
            } else if (proxy_port <= 0) {
                g.cnt_connect_deny_unmapped++;
            }
            pthread_mutex_unlock(&g.mu);

            if (!allowed || proxy_port <= 0) {
                resp.error = -EPERM;
            } else {
                int dup_fd = get_child_fd(req->pid, child_sockfd);
                if (dup_fd < 0) {
                    resp.error = -EPERM;
                } else {
                    int sock_dom = AF_INET;
                    socklen_t dl = sizeof(sock_dom);
                    (void)getsockopt(dup_fd, SOL_SOCKET, SO_DOMAIN, &sock_dom, &dl);
                    int crc = -1;
                    if (sock_dom == AF_INET6) {
                        struct sockaddr_in6 p6;
                        memset(&p6, 0, sizeof(p6));
                        p6.sin6_family = AF_INET6;
                        p6.sin6_port = htons((uint16_t)proxy_port);
                        inet_pton(AF_INET6, "::ffff:127.0.0.1", &p6.sin6_addr);
                        crc = connect(dup_fd, (struct sockaddr *)&p6, sizeof(p6));
                    } else {
                        struct sockaddr_in p4;
                        memset(&p4, 0, sizeof(p4));
                        p4.sin_family = AF_INET;
                        p4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                        p4.sin_port = htons((uint16_t)proxy_port);
                        crc = connect(dup_fd, (struct sockaddr *)&p4, sizeof(p4));
                    }
                    if (crc < 0) {
                        resp.error = -errno;
                    } else {
                        resp.val = 0;
                        resp.error = 0;
                    }
                    close(dup_fd);
                    if (crc == 0 || resp.error == -EINPROGRESS) {
                        pthread_mutex_lock(&g.mu);
                        g.cnt_connect_allow_proxied++;
                        pthread_mutex_unlock(&g.mu);
                    }
                }
            }
        } else {
            resp.error = -EPERM;
        }
    } else if (nr == SYS_bind) {
        pthread_mutex_lock(&g.mu);
        g.cnt_bind_deny++;
        pthread_mutex_unlock(&g.mu);
        resp.error = -EPERM;
    } else {
        resp.error = -EPERM;
    }

    (void)ioctl(nfd, SECCOMP_IOCTL_NOTIF_SEND, &resp);

    pthread_mutex_lock(&g.mu);
    g.in_flight_notif--;
    if (g.in_flight_notif == 0) {
        pthread_cond_broadcast(&g.drain_cv);
    }
    pthread_mutex_unlock(&g.mu);
}

int main(int argc, char *argv[]) {
    const char *ro_paths[128];
    const char *rw_paths[128];
    int n_ro = 0, n_rw = 0;
    int cmd_idx = -1;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--") == 0) {
            cmd_idx = i + 1;
            break;
        } else if (strcmp(argv[i], "--ctrl-fd") == 0 && i + 1 < argc) {
            g.ctrl_fd = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--ro") == 0 && i + 1 < argc && n_ro < 128) {
            ro_paths[n_ro++] = argv[++i];
        } else if (strcmp(argv[i], "--rw") == 0 && i + 1 < argc && n_rw < 128) {
            rw_paths[n_rw++] = argv[++i];
        } else if (strcmp(argv[i], "--proxy-map") == 0 && i + 1 < argc && g.n_maps < MAX_MAPS) {
            char tmp[128];
            snprintf(tmp, sizeof(tmp), "%s", argv[++i]);
            char *eq = strchr(tmp, '=');
            if (!eq) {
                fprintf(stderr, "Bad --proxy-map: %s\n", tmp);
                return 2;
            }
            *eq = '\0';
            int pp = atoi(eq + 1);
            if (pp <= 0 || pp > 65535 || parse_ip_port(tmp, g.maps[g.n_maps].dst_ip, &g.maps[g.n_maps].dst_port) < 0) {
                fprintf(stderr, "Bad --proxy-map values: %s\n", argv[i]);
                return 2;
            }
            g.maps[g.n_maps].proxy_port = (uint16_t)pp;
            g.n_maps++;
        } else {
            fprintf(stderr, "Unknown arg: %s\n", argv[i]);
            return 2;
        }
    }

    if (g.ctrl_fd < 3 || cmd_idx < 0 || cmd_idx >= argc) {
        fprintf(stderr, "Usage: %s --ctrl-fd <fd> [--ro p]... [--rw p]... [--proxy-map ip:p=lp]... -- <cmd> [args...]\n", argv[0]);
        return 2;
    }

    (void)prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);

    int sp[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp) < 0) {
        perror("socketpair");
        return 3;
    }

    pid_t sup_pid = getpid();
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 4;
    }
    if (pid == 0) {
        if (prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) < 0) _exit(89);
        if (getppid() != sup_pid) _exit(89);

        close(g.ctrl_fd);
        close(sp[0]);

        if (apply_landlock(ro_paths, n_ro, rw_paths, n_rw) < 0) _exit(90);
        int nfd = install_hardened_bpf_filter();
        if (nfd < 0) {
            perror("[s2_net_supervisor] seccomp");
            _exit(91);
        }
        if (write_all(sp[1], (const char *)&nfd, sizeof(nfd)) < 0) _exit(92);
        char go = 0;
        if (read(sp[1], &go, 1) != 1 || go != 'G') _exit(93);
        close(nfd);
        close(sp[1]);

        execvp(argv[cmd_idx], &argv[cmd_idx]);
        perror("[s2_net_supervisor] execvp");
        _exit(127);
    }

    /* Shield supervisor parent /proc/<pid>/environ & /mem from same-UID confined child;
     * parent dumpable=0 does NOT hinder pidfd_getfd/process_vm_readv on dumpable=1 child! */
    (void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    close(STDIN_FILENO);
    close(STDOUT_FILENO);
    close(sp[1]);

    g.child_pid = pid;
    int nfd = recv_fd_via_pidfd(pid, sp[0]);
    if (nfd < 0) {
        fprintf(stderr, "[s2_net_supervisor] failed to receive seccomp notify fd\n");
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
        return 5;
    }

    pthread_t cth;
    pthread_create(&cth, NULL, ctrl_thread_fn, NULL);
    pthread_detach(cth);

    char go = 'G';
    if (write_all(sp[0], &go, 1) < 0) {
        fprintf(stderr, "[s2_net_supervisor] failed to release child\n");
    }
    close(sp[0]);

    int child_status = 0;
    while (!g.stop) {
        struct pollfd pfd = {.fd = nfd, .events = POLLIN};
        int pr = poll(&pfd, 1, 50);
        if (pr > 0 && (pfd.revents & POLLIN)) {
            struct seccomp_notif req;
            memset(&req, 0, sizeof(req));
            if (ioctl(nfd, SECCOMP_IOCTL_NOTIF_RECV, &req) == 0) {
                handle_notif(nfd, &req);
            }
        }
        pid_t w = waitpid(pid, &child_status, WNOHANG);
        if (w == pid) {
            break;
        }
    }

    close(nfd);
    /* Cleanly reap/kill any remaining subreaper descendants even on normal exit */
    kill_descendants_recursive(getpid(), 0);
    if (waitpid(pid, &child_status, WNOHANG) == 0) {
        kill(pid, SIGKILL);
        waitpid(pid, &child_status, 0);
    }
    while (waitpid(-1, NULL, WNOHANG) > 0) {}
    int rc = WIFEXITED(child_status) ? WEXITSTATUS(child_status) : 0;
    _exit(rc);
}
