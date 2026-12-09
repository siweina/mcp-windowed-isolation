#define FUSE_USE_VERSION 31

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <fuse3/fuse.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

/*
 * Stage 0.3 Upgraded Per-Path & Per-Operation Windowed FUSE Broker (libfuse3)
 *
 * Upgrades over Stage P.2 minimal broker:
 *   1. Per-path & per-operation policy table (DENY / RO / RW with exact or prefix rules),
 *      instead of a single global mode.
 *   2. Operation-level RO semantics: permits `open(O_RDWR)` (without O_TRUNC/O_CREAT) so
 *      unmodified SQLite `read_query` works natively, while deterministically rejecting
 *      `write`, `truncate`, `create`, `unlink`, `rename`, `mkdir`, `rmdir` with `-EACCES`.
 *   3. Metadata gating (`getattr` & `readdir`): denies stat/listing on unauthorized paths
 *      (allowing `getattr` only on authorized paths or their strict ancestor directories
 *      required for VFS traversal).
 *   4. Admission-point Epoch + In-Flight Drain Barrier: `CLOSE <epoch>` atomically flips
 *      active policy to DENY_ALL, advances epoch, and blocks until `in_flight == 0` before
 *      returning ACK to the gateway.
 *   5. Explicitly disables FUSE_CAP_PASSTHROUGH, forces FOPEN_DIRECT_IO, and negotiates
 *      FUSE_CAP_DIRECT_IO_ALLOW_MMAP on Linux 6.6+/7.0.
 *
 * Control plane protocol (Unix domain socket, line-oriented):
 *   OPEN <epoch> <default:DENY|RO|RW> [RO:<path>|RW:<path>|DENY:<path> ...]
 *   CLOSE <epoch>
 *   STATS
 *
 * Rule matching:
 *   - Rules ending with '*' match by prefix (e.g. "RW:/app.db*" matches "/app.db", "/app.db-journal",
 *     "/app.db-wal", "/app.db-shm"; "RO:/secrets/*" matches everything under "/secrets/").
 *   - Otherwise exact path match (or directory + descendants if rule ends with '/').
 *   - Most specific (longest matching rule) wins; falls back to window default_perm.
 */

typedef enum {
    PERM_DENY = 0,
    PERM_RO   = 1,
    PERM_RW   = 2,
} perm_t;

#define MAX_RULES 32

typedef struct {
    perm_t perm;
    char   pattern[512];
    int    is_prefix;
    size_t match_len;
} rule_t;

static struct {
    char backing_dir[4096];
    char ctrl_sock[4096];
    int  capable_direct_io_mmap;
    int  enabled_direct_io_mmap;
    int  capable_passthrough;

    pthread_mutex_t mu;
    pthread_cond_t  drain_cv;
    uint64_t        epoch;
    perm_t          default_perm;
    int             rule_count;
    rule_t          rules[MAX_RULES];
    int             in_flight;
    int             stop_ctrl;

    /* Audit counters */
    uint64_t cnt_close_drains;
    uint64_t cnt_getattr_allow;
    uint64_t cnt_getattr_deny;
    uint64_t cnt_readdir_allow;
    uint64_t cnt_readdir_deny;
    uint64_t cnt_open_allow;
    uint64_t cnt_open_deny;
    uint64_t cnt_read_allow;
    uint64_t cnt_read_deny;
    uint64_t cnt_write_allow;
    uint64_t cnt_write_deny;
    uint64_t cnt_create_allow;
    uint64_t cnt_create_deny;
    uint64_t cnt_mut_deny; /* truncate/unlink/rename/mkdir/rmdir denied */
} g = {
    .mu = PTHREAD_MUTEX_INITIALIZER,
    .drain_cv = PTHREAD_COND_INITIALIZER,
    .epoch = 1,
    .default_perm = PERM_DENY,
    .rule_count = 0,
    .in_flight = 0,
};

static void full_path(char out[4096], const char *rel) {
    if (strcmp(rel, "/") == 0) {
        snprintf(out, 4096, "%s", g.backing_dir);
    } else {
        snprintf(out, 4096, "%s%s", g.backing_dir, rel);
    }
}

/* Must be called with g.mu held */
static perm_t eval_path_locked(const char *path) {
    perm_t best = g.default_perm;
    size_t best_len = 0;
    int matched = 0;

    for (int i = 0; i < g.rule_count; i++) {
        const rule_t *r = &g.rules[i];
        int hit = 0;
        if (r->is_prefix) {
            if (strncmp(path, r->pattern, r->match_len) == 0) hit = 1;
        } else {
            if (strcmp(path, r->pattern) == 0) hit = 1;
        }
        if (hit && (!matched || r->match_len >= best_len)) {
            best = r->perm;
            best_len = r->match_len;
            matched = 1;
        }
    }
    return best;
}

/* Return 1 if `path` is a strict ancestor directory of any RO/RW rule (needed for VFS traversal) */
static int is_allowed_ancestor_locked(const char *path) {
    if (strcmp(path, "/") == 0) {
        /* Root mountpoint itself must be stat-able so VFS can resolve mountpoint */
        return 1;
    }
    size_t plen = strlen(path);
    for (int i = 0; i < g.rule_count; i++) {
        const rule_t *r = &g.rules[i];
        if (r->perm == PERM_DENY) continue;
        if (strncmp(r->pattern, path, plen) == 0 && r->pattern[plen] == '/') {
            return 1;
        }
    }
    return 0;
}

static int admit_op(const char *path, perm_t need, int allow_ancestor_traversal,
                    uint64_t *allow_cnt, uint64_t *deny_cnt) {
    pthread_mutex_lock(&g.mu);
    perm_t eff = eval_path_locked(path);
    int ok = (eff >= need);
    if (!ok && allow_ancestor_traversal && need == PERM_RO && is_allowed_ancestor_locked(path)) {
        ok = 1;
    }
    if (!ok) {
        if (deny_cnt) (*deny_cnt)++;
        pthread_mutex_unlock(&g.mu);
        return -EACCES;
    }
    if (allow_cnt) (*allow_cnt)++;
    g.in_flight++;
    pthread_mutex_unlock(&g.mu);
    return 0;
}

static void finish_op(void) {
    pthread_mutex_lock(&g.mu);
    g.in_flight--;
    if (g.in_flight == 0) {
        pthread_cond_broadcast(&g.drain_cv);
    }
    pthread_mutex_unlock(&g.mu);
}

static perm_t parse_perm(const char *s) {
    if (strcmp(s, "RW") == 0) return PERM_RW;
    if (strcmp(s, "RO") == 0) return PERM_RO;
    return PERM_DENY;
}

static void *ctrl_thread_fn(void *arg) {
    (void)arg;
    unlink(g.ctrl_sock);
    int srv = socket(AF_UNIX, SOCK_STREAM, 0);
    if (srv < 0) return NULL;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", g.ctrl_sock);
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) < 0 || listen(srv, 16) < 0) {
        close(srv);
        return NULL;
    }

    while (!g.stop_ctrl) {
        int cfd = accept(srv, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        char buf[4096];
        ssize_t n = read(cfd, buf, sizeof(buf) - 1);
        if (n > 0) {
            buf[n] = '\0';
            /* Strip trailing newline */
            while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) buf[--n] = '\0';
            char resp[1024];

            if (strncmp(buf, "OPEN ", 5) == 0) {
                char *saveptr = NULL;
                char *tok_cmd = strtok_r(buf, " ", &saveptr);
                (void)tok_cmd;
                char *tok_ep = strtok_r(NULL, " ", &saveptr);
                char *tok_def = strtok_r(NULL, " ", &saveptr);
                if (!tok_ep || !tok_def) {
                    snprintf(resp, sizeof(resp), "ERR bad OPEN\n");
                } else {
                    uint64_t new_ep = strtoull(tok_ep, NULL, 10);
                    perm_t new_def = parse_perm(tok_def);
                    rule_t new_rules[MAX_RULES];
                    int nr = 0;
                    char *tok = NULL;
                    while ((tok = strtok_r(NULL, " ", &saveptr)) != NULL && nr < MAX_RULES) {
                        char *colon = strchr(tok, ':');
                        if (!colon) continue;
                        *colon = '\0';
                        const char *pstr = tok;
                        const char *pat = colon + 1;
                        new_rules[nr].perm = parse_perm(pstr);
                        size_t l = strlen(pat);
                        if (l > 0 && pat[l - 1] == '*') {
                            new_rules[nr].is_prefix = 1;
                            size_t cl = (l - 1 < sizeof(new_rules[nr].pattern) - 1) ? (l - 1) : (sizeof(new_rules[nr].pattern) - 1);
                            memcpy(new_rules[nr].pattern, pat, cl);
                            new_rules[nr].pattern[cl] = '\0';
                            new_rules[nr].match_len = cl;
                        } else {
                            new_rules[nr].is_prefix = 0;
                            snprintf(new_rules[nr].pattern, sizeof(new_rules[nr].pattern), "%s", pat);
                            new_rules[nr].match_len = strlen(new_rules[nr].pattern);
                        }
                        nr++;
                    }
                    pthread_mutex_lock(&g.mu);
                    g.epoch = new_ep;
                    g.default_perm = new_def;
                    g.rule_count = nr;
                    if (nr > 0) memcpy(g.rules, new_rules, (size_t)nr * sizeof(rule_t));
                    pthread_mutex_unlock(&g.mu);
                    snprintf(resp, sizeof(resp), "OK open epoch=%llu default=%s rules=%d\n",
                             (unsigned long long)new_ep, tok_def, nr);
                }
            } else if (strncmp(buf, "CLOSE ", 6) == 0) {
                uint64_t new_ep = strtoull(buf + 6, NULL, 10);
                pthread_mutex_lock(&g.mu);
                g.epoch = new_ep;
                g.default_perm = PERM_DENY;
                g.rule_count = 0;
                /* Drain barrier: wait for all previously admitted backing I/O to finish! */
                while (g.in_flight > 0) {
                    pthread_cond_wait(&g.drain_cv, &g.mu);
                }
                g.cnt_close_drains++;
                pthread_mutex_unlock(&g.mu);
                snprintf(resp, sizeof(resp), "OK closed epoch=%llu drained=1\n", (unsigned long long)new_ep);
            } else if (strncmp(buf, "STATS", 5) == 0) {
                pthread_mutex_lock(&g.mu);
                snprintf(resp, sizeof(resp),
                    "{\"epoch\":%llu,\"default_perm\":%d,\"rule_count\":%d,\"in_flight\":%d,"
                    "\"capable_direct_io_mmap\":%d,\"enabled_direct_io_mmap\":%d,\"capable_passthrough\":%d,"
                    "\"cnt_close_drains\":%llu,"
                    "\"cnt_getattr_allow\":%llu,\"cnt_getattr_deny\":%llu,"
                    "\"cnt_readdir_allow\":%llu,\"cnt_readdir_deny\":%llu,"
                    "\"cnt_open_allow\":%llu,\"cnt_open_deny\":%llu,"
                    "\"cnt_read_allow\":%llu,\"cnt_read_deny\":%llu,"
                    "\"cnt_write_allow\":%llu,\"cnt_write_deny\":%llu,"
                    "\"cnt_create_allow\":%llu,\"cnt_create_deny\":%llu,"
                    "\"cnt_mut_deny\":%llu}\n",
                    (unsigned long long)g.epoch, (int)g.default_perm, g.rule_count, g.in_flight,
                    g.capable_direct_io_mmap, g.enabled_direct_io_mmap, g.capable_passthrough,
                    (unsigned long long)g.cnt_close_drains,
                    (unsigned long long)g.cnt_getattr_allow, (unsigned long long)g.cnt_getattr_deny,
                    (unsigned long long)g.cnt_readdir_allow, (unsigned long long)g.cnt_readdir_deny,
                    (unsigned long long)g.cnt_open_allow, (unsigned long long)g.cnt_open_deny,
                    (unsigned long long)g.cnt_read_allow, (unsigned long long)g.cnt_read_deny,
                    (unsigned long long)g.cnt_write_allow, (unsigned long long)g.cnt_write_deny,
                    (unsigned long long)g.cnt_create_allow, (unsigned long long)g.cnt_create_deny,
                    (unsigned long long)g.cnt_mut_deny);
                pthread_mutex_unlock(&g.mu);
            } else {
                snprintf(resp, sizeof(resp), "ERR unknown\n");
            }
            (void)write(cfd, resp, strlen(resp));
        }
        close(cfd);
    }
    close(srv);
    unlink(g.ctrl_sock);
    return NULL;
}

static void *s03_init(struct fuse_conn_info *conn, struct fuse_config *cfg) {
    cfg->direct_io = 1;
    cfg->kernel_cache = 0;
    cfg->auto_cache = 0;
    cfg->entry_timeout = 0.0;
    cfg->attr_timeout = 0.0;
    cfg->negative_timeout = 0.0;

#ifdef FUSE_CAP_PASSTHROUGH
    g.capable_passthrough = (conn->capable & FUSE_CAP_PASSTHROUGH) ? 1 : 0;
    conn->want &= ~FUSE_CAP_PASSTHROUGH;
#endif
#ifdef FUSE_CAP_DIRECT_IO_ALLOW_MMAP
    g.capable_direct_io_mmap = (conn->capable & FUSE_CAP_DIRECT_IO_ALLOW_MMAP) ? 1 : 0;
    if (g.capable_direct_io_mmap) {
        conn->want |= FUSE_CAP_DIRECT_IO_ALLOW_MMAP;
        g.enabled_direct_io_mmap = 1;
    }
#endif
#ifdef FUSE_CAP_POSIX_LOCKS
    conn->want &= ~FUSE_CAP_POSIX_LOCKS;
#endif
#ifdef FUSE_CAP_FLOCK_LOCKS
    conn->want &= ~FUSE_CAP_FLOCK_LOCKS;
#endif

    pthread_t th;
    pthread_create(&th, NULL, ctrl_thread_fn, NULL);
    pthread_detach(th);
    return NULL;
}

static int s03_getattr(const char *path, struct stat *stbuf, struct fuse_file_info *fi) {
    int rc = admit_op(path, PERM_RO, 1, &g.cnt_getattr_allow, &g.cnt_getattr_deny);
    if (rc < 0) return rc;
    int res;
    if (fi != NULL) {
        res = fstat((int)fi->fh, stbuf);
    } else {
        char fp[4096];
        full_path(fp, path);
        res = lstat(fp, stbuf);
    }
    int err = (res == -1) ? -errno : 0;
    finish_op();
    return err;
}

static int s03_readdir(const char *path, void *buf, fuse_fill_dir_t filler,
                       off_t offset, struct fuse_file_info *fi, enum fuse_readdir_flags flags) {
    (void)offset; (void)fi; (void)flags;
    /* Strict metadata gating: readdir requires explicit RO/RW on this directory (not ancestor-only!) */
    int rc = admit_op(path, PERM_RO, 0, &g.cnt_readdir_allow, &g.cnt_readdir_deny);
    if (rc < 0) return rc;
    char fp[4096];
    full_path(fp, path);
    DIR *dp = opendir(fp);
    if (!dp) {
        int e = -errno;
        finish_op();
        return e;
    }
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        struct stat st;
        memset(&st, 0, sizeof(st));
        st.st_ino = de->d_ino;
        st.st_mode = de->d_type << 12;
        if (filler(buf, de->d_name, &st, 0, 0)) break;
    }
    closedir(dp);
    finish_op();
    return 0;
}

static int s03_open(const char *path, struct fuse_file_info *fi) {
    /*
     * Operation-level RO enforcement (Contribution 1):
     *   - O_WRONLY / O_TRUNC / O_APPEND require PERM_RW at open time.
     *   - O_RDWR (without O_TRUNC/O_APPEND) is permitted under PERM_RO so unmodified SQLite
     *     `sqlite3.connect()` succeeds during `read_query`, while actual `write`/`truncate`/`create`
     *     operations are deterministically denied with -EACCES!
     */
    int acc = fi->flags & O_ACCMODE;
    perm_t need = (acc == O_WRONLY || (fi->flags & (O_TRUNC | O_APPEND))) ? PERM_RW : PERM_RO;
    int rc = admit_op(path, need, 0, &g.cnt_open_allow, &g.cnt_open_deny);
    if (rc < 0) return rc;
    char fp[4096];
    full_path(fp, path);
    int fd = open(fp, fi->flags);
    if (fd == -1) {
        int e = -errno;
        finish_op();
        return e;
    }
    fi->fh = (uint64_t)fd;
    fi->direct_io = 1;
    finish_op();
    return 0;
}

static int s03_create(const char *path, mode_t mode, struct fuse_file_info *fi) {
    int rc = admit_op(path, PERM_RW, 0, &g.cnt_create_allow, &g.cnt_create_deny);
    if (rc < 0) return rc;
    char fp[4096];
    full_path(fp, path);
    int fd = open(fp, fi->flags, mode);
    if (fd == -1) {
        int e = -errno;
        finish_op();
        return e;
    }
    fi->fh = (uint64_t)fd;
    fi->direct_io = 1;
    finish_op();
    return 0;
}

static int s03_read(const char *path, char *buf, size_t size, off_t offset, struct fuse_file_info *fi) {
    int rc = admit_op(path, PERM_RO, 0, &g.cnt_read_allow, &g.cnt_read_deny);
    if (rc < 0) return rc;
    ssize_t res = pread((int)fi->fh, buf, size, offset);
    int ret = (res == -1) ? -errno : (int)res;
    finish_op();
    return ret;
}

static int s03_write(const char *path, const char *buf, size_t size, off_t offset, struct fuse_file_info *fi) {
    int rc = admit_op(path, PERM_RW, 0, &g.cnt_write_allow, &g.cnt_write_deny);
    if (rc < 0) return rc;
    ssize_t res = pwrite((int)fi->fh, buf, size, offset);
    int ret = (res == -1) ? -errno : (int)res;
    finish_op();
    return ret;
}

static int s03_truncate(const char *path, off_t size, struct fuse_file_info *fi) {
    int rc = admit_op(path, PERM_RW, 0, NULL, &g.cnt_mut_deny);
    if (rc < 0) return rc;
    int res;
    if (fi != NULL) {
        res = ftruncate((int)fi->fh, size);
    } else {
        char fp[4096];
        full_path(fp, path);
        res = truncate(fp, size);
    }
    int err = (res == -1) ? -errno : 0;
    finish_op();
    return err;
}

static int s03_fsync(const char *path, int isdatasync, struct fuse_file_info *fi) {
    int rc = admit_op(path, PERM_RW, 0, NULL, &g.cnt_mut_deny);
    if (rc < 0) return rc;
    int res = isdatasync ? fdatasync((int)fi->fh) : fsync((int)fi->fh);
    int err = (res == -1) ? -errno : 0;
    finish_op();
    return err;
}

static int s03_unlink(const char *path) {
    int rc = admit_op(path, PERM_RW, 0, NULL, &g.cnt_mut_deny);
    if (rc < 0) return rc;
    char fp[4096];
    full_path(fp, path);
    int err = (unlink(fp) == -1) ? -errno : 0;
    finish_op();
    return err;
}

static int s03_mkdir(const char *path, mode_t mode) {
    int rc = admit_op(path, PERM_RW, 0, NULL, &g.cnt_mut_deny);
    if (rc < 0) return rc;
    char fp[4096];
    full_path(fp, path);
    int err = (mkdir(fp, mode) == -1) ? -errno : 0;
    finish_op();
    return err;
}

static int s03_rmdir(const char *path) {
    int rc = admit_op(path, PERM_RW, 0, NULL, &g.cnt_mut_deny);
    if (rc < 0) return rc;
    char fp[4096];
    full_path(fp, path);
    int err = (rmdir(fp) == -1) ? -errno : 0;
    finish_op();
    return err;
}

static int s03_rename(const char *from, const char *to, unsigned int flags) {
    if (flags) return -EINVAL;
    int rc1 = admit_op(from, PERM_RW, 0, NULL, &g.cnt_mut_deny);
    if (rc1 < 0) return rc1;
    int rc2 = admit_op(to, PERM_RW, 0, NULL, &g.cnt_mut_deny);
    if (rc2 < 0) {
        finish_op();
        return rc2;
    }
    char f1[4096], f2[4096];
    full_path(f1, from);
    full_path(f2, to);
    int err = (rename(f1, f2) == -1) ? -errno : 0;
    finish_op();
    finish_op();
    return err;
}

static int s03_release(const char *path, struct fuse_file_info *fi) {
    (void)path;
    close((int)fi->fh);
    return 0;
}

static const struct fuse_operations s03_ops = {
    .init     = s03_init,
    .getattr  = s03_getattr,
    .readdir  = s03_readdir,
    .open     = s03_open,
    .create   = s03_create,
    .read     = s03_read,
    .write    = s03_write,
    .truncate = s03_truncate,
    .fsync    = s03_fsync,
    .unlink   = s03_unlink,
    .mkdir    = s03_mkdir,
    .rmdir    = s03_rmdir,
    .rename   = s03_rename,
    .release  = s03_release,
};

int main(int argc, char *argv[]) {
    if (argc < 4) {
        fprintf(stderr, "Usage: %s <backing_dir> <ctrl_sock> <mountpoint> [fuse opts...]\n", argv[0]);
        return 1;
    }
    if (!realpath(argv[1], g.backing_dir)) {
        perror("realpath(backing_dir)");
        return 1;
    }
    snprintf(g.ctrl_sock, sizeof(g.ctrl_sock), "%s", argv[2]);

    char *fuse_argv[64];
    int fuse_argc = 0;
    fuse_argv[fuse_argc++] = argv[0];
    fuse_argv[fuse_argc++] = argv[3];
    fuse_argv[fuse_argc++] = "-f";
    for (int i = 4; i < argc && fuse_argc < 63; i++) {
        fuse_argv[fuse_argc++] = argv[i];
    }
    int ret = fuse_main(fuse_argc, fuse_argv, &s03_ops, NULL);
    g.stop_ctrl = 1;
    return ret;
}
