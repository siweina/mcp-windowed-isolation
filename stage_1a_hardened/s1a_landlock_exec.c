#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/landlock.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

/*
 * Stage 1A Hardened Unprivileged Landlock ABI 8 Launcher (P0-1)
 *
 * Enforces:
 *   1. Filesystem static ceiling (--ro / --rw paths; backing dir NEVER granted).
 *   2. IPC & Signal domain scoping (Linux 6.12+ / ABI >= 6, verified on Linux 7.0 ABI 8):
 *        - LANDLOCK_SCOPE_SIGNAL: blocks kill()/tgkill() against broker, gateway, or
 *          any process outside this Landlock domain (while permitting intra-domain
 *          signals such as desktop-commander force_terminate on its own child REPL!).
 *        - LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET: blocks connect() to abstract UNIX
 *          sockets created outside this Landlock domain.
 *
 * Usage:
 *   ./s1a_landlock_exec [--no-ipc-scope] [--ro <path>]... [--rw <path>]... -- <cmd> [args...]
 */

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

static int add_path_rule(int ruleset_fd, const char *path, int is_rw, uint64_t handled_fs) {
    int fd = open(path, O_PATH | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT) return 0;
        fprintf(stderr, "[s1a_landlock_exec] open(%s): %s\n", path, strerror(errno));
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) < 0) {
        close(fd);
        return -1;
    }
    uint64_t mask;
    if (S_ISDIR(st.st_mode)) {
        mask = (is_rw ? ACCESS_FS_RW : ACCESS_FS_RO) & handled_fs;
    } else {
        mask = (is_rw ? ACCESS_FILE_RW : ACCESS_FILE_RO) & handled_fs;
    }
    struct landlock_path_beneath_attr rule = {
        .allowed_access = mask,
        .parent_fd = fd,
    };
    int rc = (int)syscall(SYS_landlock_add_rule, ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &rule, 0);
    if (rc < 0) {
        fprintf(stderr, "[s1a_landlock_exec] add_rule(%s): %s\n", path, strerror(errno));
    }
    close(fd);
    return rc;
}

int main(int argc, char *argv[]) {
    const char *ro_paths[128];
    const char *rw_paths[128];
    int n_ro = 0, n_rw = 0;
    int enable_ipc_scope = 1;
    int cmd_idx = -1;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--") == 0) {
            cmd_idx = i + 1;
            break;
        } else if (strcmp(argv[i], "--no-ipc-scope") == 0) {
            enable_ipc_scope = 0;
        } else if (strcmp(argv[i], "--ro") == 0 && i + 1 < argc && n_ro < 128) {
            ro_paths[n_ro++] = argv[++i];
        } else if (strcmp(argv[i], "--rw") == 0 && i + 1 < argc && n_rw < 128) {
            rw_paths[n_rw++] = argv[++i];
        } else {
            fprintf(stderr, "Unknown arg: %s\n", argv[i]);
            return 2;
        }
    }
    if (cmd_idx < 0 || cmd_idx >= argc) {
        fprintf(stderr, "Usage: %s [--no-ipc-scope] [--ro path]... [--rw path]... -- <cmd> [args...]\n", argv[0]);
        return 2;
    }

    int abi = (int)syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 1) {
        perror("landlock ABI");
        return 3;
    }
    if (enable_ipc_scope && abi < 6) {
        fprintf(stderr, "[s1a_landlock_exec] fail-closed: kernel Landlock ABI %d < 6 (IPC/signal scope unsupported)\n", abi);
        return 3;
    }

    uint64_t handled = ACCESS_FS_RW;
    if (abi < 2) handled &= ~LANDLOCK_ACCESS_FS_REFER;
    if (abi < 3) handled &= ~LANDLOCK_ACCESS_FS_TRUNCATE;

    uint64_t scoped = 0;
    if (enable_ipc_scope) {
        scoped = LANDLOCK_SCOPE_SIGNAL | LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET;
    }

    struct landlock_ruleset_attr attr = {
        .handled_access_fs = handled,
        .handled_access_net = 0,
        .scoped = scoped,
    };
    int rfd = (int)syscall(SYS_landlock_create_ruleset, &attr, sizeof(attr), 0);
    if (rfd < 0) {
        perror("landlock_create_ruleset");
        return 4;
    }

    for (int i = 0; i < n_ro; i++) {
        if (add_path_rule(rfd, ro_paths[i], 0, handled) < 0) return 5;
    }
    for (int i = 0; i < n_rw; i++) {
        if (add_path_rule(rfd, rw_paths[i], 1, handled) < 0) return 6;
    }

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) {
        perror("PR_SET_NO_NEW_PRIVS");
        return 7;
    }
    if (syscall(SYS_landlock_restrict_self, rfd, 0) < 0) {
        perror("landlock_restrict_self");
        return 8;
    }
    close(rfd);

    execvp(argv[cmd_idx], &argv[cmd_idx]);
    perror("execvp");
    return 127;
}
