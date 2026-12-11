#define _GNU_SOURCE
#define FUSE_USE_VERSION 31

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <fuse3/fuse.h>
#include <linux/openat2.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

/*
 * Stage 2 Production Windowed FUSE Broker (libfuse3)
 *
 * Upgrades over Stage 1C:
 *   - Strict all-or-nothing OPEN parsing:
 *       * MAX_RULES raised from 32 -> 128, control line buffer -> 16384 bytes.
 *       * Truncated line (missing '\n' before buffer end) drains remainder and
 *         rejects with `ERR line_too_long` (never applies partial rules!).
 *       * Any malformed perm, missing ':', empty pattern, or > MAX_RULES count
 *         rejects the ENTIRE OPEN with `ERR bad_perm / bad_rule / rule_overflow`
 *         leaving current state completely untouched!
 *   - Retains all Stage 1C hardening: anonymous --ctrl-fd socketpair,
 *     openat2(backing_dirfd, rel, RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS),
 *     monotonic epoch guard, direct_io=1, passthrough disabled, in_flight drain.
 */

#ifndef SYS_openat2
#define SYS_openat2 437
#endif

typedef enum {
    PERM_DENY = 0,
    PERM_RO   = 1,
    PERM_RW   = 2,
} perm_t;

#define MAX_RULES 128
#define CTRL_BUF_SZ 16384

typedef struct {
    perm_t perm;
    char   pattern[512];
    int    is_prefix;
    size_t match_len;
} rule_t;

static struct {
    char backing_dir[4096];
    int  backing_dirfd;
    int  ctrl_fd;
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
    int             max_in_flight_seen;
    int             slow_write_ms;
    int             fault_open_error;
    int             stop_ctrl;

    /* Audit counters */
    uint64_t cnt_close_drains;
    uint64_t cnt_close_waited;
    uint64_t cnt_stale_open_rejected;
    uint64_t cnt_bad_open_rejected;
    uint64_t cnt_symlink_escape_deny;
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
    uint64_t cnt_mut_deny;
} g = {
    .backing_dirfd = -1,
    .ctrl_fd = -1,
    .mu = PTHREAD_MUTEX_INITIALIZER,
    .drain_cv = PTHREAD_COND_INITIALIZER,
    .epoch = 1,
    .default_perm = PERM_DENY,
    .rule_count = 0,
    .in_flight = 0,
    .max_in_flight_seen = 0,
    .slow_write_ms = 0,
    .fault_open_error = 0,
};

static const char *rel_from_fuse(const char *path) {
    if (!path || strcmp(path, "/") == 0) return ".";
    while (*path == '/') path++;
    return (*path == '\0') ? "." : path;
}

static int safe_openat2(const char *rel, uint64_t flags, uint64_t mode) {
    struct open_how how;
    memset(&how, 0, sizeof(how));
    how.flags = flags;
    how.mode = (flags & (O_CREAT | O_TMPFILE)) ? (mode & 07777ULL) : 0ULL;
    how.resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS;

    int fd = (int)syscall(SYS_openat2, g.backing_dirfd, rel, &how, sizeof(how));
    if (fd < 0 && (errno == ELOOP || errno == EXDEV)) {
        int saved = errno;
        pthread_mutex_lock(&g.mu);
        g.cnt_symlink_escape_deny++;
        pthread_mutex_unlock(&g.mu);
        errno = saved;
    }
    return fd;
}

static int open_parent_safe(const char *fuse_path, char base_out[512]) {
    const char *rel = rel_from_fuse(fuse_path);
    if (strcmp(rel, ".") == 0) return -EINVAL;

    const char *slash = strrchr(rel, '/');
    char parent_rel[4096];
    const char *base = NULL;
    if (!slash) {
        snprintf(parent_rel, sizeof(parent_rel), ".");
        base = rel;
    } else {
        size_t plen = (size_t)(slash - rel);
        if (plen == 0 || plen >= sizeof(parent_rel)) return -ENAMETOOLONG;
        memcpy(parent_rel, rel, plen);
        parent_rel[plen] = '\0';
        base = slash + 1;
    }
    if (!base || *base == '\0' || strcmp(base, ".") == 0 || strcmp(base, "..") == 0) {
        return -EINVAL;
    }
    if (strlen(base) >= 512) return -ENAMETOOLONG;
    snprintf(base_out, 512, "%s", base);

    int pfd = safe_openat2(parent_rel, O_PATH | O_DIRECTORY | O_CLOEXEC, 0);
    if (pfd < 0) return -errno;
    return pfd;
}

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

static int is_allowed_ancestor_locked(const char *path) {
    if (strcmp(path, "/") == 0) return 1;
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
    if (g.in_flight > g.max_in_flight_seen) {
        g.max_in_flight_seen = g.in_flight;
    }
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

static int parse_perm_strict(const char *s, perm_t *out) {
    if (!s) return -1;
    if (strcmp(s, "RW") == 0)   { *out = PERM_RW;   return 0; }
    if (strcmp(s, "RO") == 0)   { *out = PERM_RO;   return 0; }
    if (strcmp(s, "DENY") == 0) { *out = PERM_DENY; return 0; }
    return -1;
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

static void *ctrl_thread_fn(void *arg) {
    (void)arg;
    FILE *fp = fdopen(g.ctrl_fd, "r");
    if (!fp) return NULL;

    char ready_msg[128];
    snprintf(ready_msg, sizeof(ready_msg), "READY pid=%d\n", (int)getpid());
    if (write_all(g.ctrl_fd, ready_msg, strlen(ready_msg)) < 0) {
        fclose(fp);
        return NULL;
    }

    char buf[CTRL_BUF_SZ];
    while (!g.stop_ctrl && fgets(buf, sizeof(buf), fp) != NULL) {
        size_t n = strlen(buf);
        /* Strict truncation detection: if full buffer has no '\n' and not EOF, reject! */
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

        char resp[1792];
        if (strncmp(buf, "OPEN ", 5) == 0) {
            char *saveptr = NULL;
            (void)strtok_r(buf, " ", &saveptr);
            char *tok_ep = strtok_r(NULL, " ", &saveptr);
            char *tok_def = strtok_r(NULL, " ", &saveptr);
            uint64_t new_ep = 0;
            perm_t new_def = PERM_DENY;
            if (parse_u64_strict(tok_ep, &new_ep) < 0 || parse_perm_strict(tok_def, &new_def) < 0) {
                pthread_mutex_lock(&g.mu);
                g.cnt_bad_open_rejected++;
                pthread_mutex_unlock(&g.mu);
                snprintf(resp, sizeof(resp), "ERR bad_open_header\n");
            } else {
                rule_t new_rules[MAX_RULES];
                int nr = 0;
                int parse_err = 0;
                const char *err_tag = "bad_rule";
                char *tok = NULL;
                while ((tok = strtok_r(NULL, " ", &saveptr)) != NULL) {
                    if (nr >= MAX_RULES) {
                        parse_err = 1;
                        err_tag = "rule_overflow";
                        break;
                    }
                    char *colon = strchr(tok, ':');
                    if (!colon || colon == tok || colon[1] == '\0') {
                        parse_err = 1;
                        err_tag = "malformed_rule";
                        break;
                    }
                    *colon = '\0';
                    perm_t rp = PERM_DENY;
                    if (parse_perm_strict(tok, &rp) < 0) {
                        parse_err = 1;
                        err_tag = "bad_rule_perm";
                        break;
                    }
                    const char *pat = colon + 1;
                    size_t l = strlen(pat);
                    if (pat[0] != '/' || l >= sizeof(new_rules[nr].pattern)) {
                        parse_err = 1;
                        err_tag = "bad_rule_pattern";
                        break;
                    }
                    new_rules[nr].perm = rp;
                    if (l > 0 && pat[l - 1] == '*') {
                        new_rules[nr].is_prefix = 1;
                        size_t cl = l - 1;
                        memcpy(new_rules[nr].pattern, pat, cl);
                        new_rules[nr].pattern[cl] = '\0';
                        new_rules[nr].match_len = cl;
                    } else {
                        new_rules[nr].is_prefix = 0;
                        memcpy(new_rules[nr].pattern, pat, l + 1);
                        new_rules[nr].match_len = l;
                    }
                    nr++;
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
                        snprintf(resp, sizeof(resp), "ERR injected_fuse_open_error\n");
                    } else if (new_ep <= g.epoch) {
                        g.cnt_stale_open_rejected++;
                        uint64_t cur = g.epoch;
                        pthread_mutex_unlock(&g.mu);
                        snprintf(resp, sizeof(resp), "ERR stale_epoch req=%llu cur=%llu\n",
                                 (unsigned long long)new_ep, (unsigned long long)cur);
                    } else {
                        g.epoch = new_ep;
                        g.default_perm = new_def;
                        g.rule_count = nr;
                        if (nr > 0) memcpy(g.rules, new_rules, (size_t)nr * sizeof(rule_t));
                        pthread_mutex_unlock(&g.mu);
                        snprintf(resp, sizeof(resp), "OK open epoch=%llu default=%s rules=%d\n",
                                 (unsigned long long)new_ep, tok_def, nr);
                    }
                }
            }
        } else if (strncmp(buf, "CLOSE ", 6) == 0) {
            uint64_t new_ep = 0;
            if (parse_u64_strict(buf + 6, &new_ep) < 0) new_ep = 0;
            int waited = 0;
            pthread_mutex_lock(&g.mu);
            if (new_ep > g.epoch) {
                g.epoch = new_ep;
            }
            g.default_perm = PERM_DENY;
            g.rule_count = 0;
            while (g.in_flight > 0) {
                waited = 1;
                pthread_cond_wait(&g.drain_cv, &g.mu);
            }
            g.cnt_close_drains++;
            if (waited) g.cnt_close_waited++;
            int max_if = g.max_in_flight_seen;
            uint64_t eff_ep = g.epoch;
            pthread_mutex_unlock(&g.mu);
            snprintf(resp, sizeof(resp), "OK closed epoch=%llu drained=1 waited=%d max_in_flight=%d\n",
                     (unsigned long long)eff_ep, waited, max_if);
        } else if (strncmp(buf, "SET_SLOW_WRITE_MS ", 18) == 0) {
            int ms = atoi(buf + 18);
            if (ms < 0) ms = 0;
            if (ms > 5000) ms = 5000;
            pthread_mutex_lock(&g.mu);
            g.slow_write_ms = ms;
            pthread_mutex_unlock(&g.mu);
            snprintf(resp, sizeof(resp), "OK slow_write_ms=%d\n", ms);
        } else if (strncmp(buf, "SET_FAULT ", 10) == 0) {
            pthread_mutex_lock(&g.mu);
            g.fault_open_error = (strcmp(buf + 10, "open_error") == 0) ? 1 : 0;
            int fval = g.fault_open_error;
            pthread_mutex_unlock(&g.mu);
            snprintf(resp, sizeof(resp), "OK fault_open_error=%d\n", fval);
        } else if (strcmp(buf, "STATS") == 0) {
            pthread_mutex_lock(&g.mu);
            snprintf(resp, sizeof(resp),
                "{\"pid\":%d,\"epoch\":%llu,\"default_perm\":%d,\"rule_count\":%d,"
                "\"in_flight\":%d,\"max_in_flight_seen\":%d,"
                "\"capable_direct_io_mmap\":%d,\"enabled_direct_io_mmap\":%d,\"capable_passthrough\":%d,"
                "\"cnt_close_drains\":%llu,\"cnt_close_waited\":%llu,"
                "\"cnt_stale_open_rejected\":%llu,\"cnt_bad_open_rejected\":%llu,\"cnt_symlink_escape_deny\":%llu,"
                "\"cnt_getattr_allow\":%llu,\"cnt_getattr_deny\":%llu,"
                "\"cnt_readdir_allow\":%llu,\"cnt_readdir_deny\":%llu,"
                "\"cnt_open_allow\":%llu,\"cnt_open_deny\":%llu,"
                "\"cnt_read_allow\":%llu,\"cnt_read_deny\":%llu,"
                "\"cnt_write_allow\":%llu,\"cnt_write_deny\":%llu,"
                "\"cnt_create_allow\":%llu,\"cnt_create_deny\":%llu,"
                "\"cnt_mut_deny\":%llu}\n",
                (int)getpid(), (unsigned long long)g.epoch, (int)g.default_perm, g.rule_count,
                g.in_flight, g.max_in_flight_seen,
                g.capable_direct_io_mmap, g.enabled_direct_io_mmap, g.capable_passthrough,
                (unsigned long long)g.cnt_close_drains, (unsigned long long)g.cnt_close_waited,
                (unsigned long long)g.cnt_stale_open_rejected, (unsigned long long)g.cnt_bad_open_rejected,
                (unsigned long long)g.cnt_symlink_escape_deny,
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
        if (write_all(g.ctrl_fd, resp, strlen(resp)) < 0) {
            break;
        }
    }
    pthread_mutex_lock(&g.mu);
    g.default_perm = PERM_DENY;
    g.rule_count = 0;
    pthread_mutex_unlock(&g.mu);
    fclose(fp);
    return NULL;
}

static void *s2_init(struct fuse_conn_info *conn, struct fuse_config *cfg) {
    /* Shield FUSE TCB /proc/<pid>/environ & /proc/<pid>/mem from same-UID confined servers */
    (void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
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

static int s2_getattr(const char *path, struct stat *stbuf, struct fuse_file_info *fi) {
    int rc = admit_op(path, PERM_RO, 1, &g.cnt_getattr_allow, &g.cnt_getattr_deny);
    if (rc < 0) return rc;
    int err = 0;
    if (fi != NULL) {
        if (fstat((int)fi->fh, stbuf) == -1) err = -errno;
    } else {
        const char *rel = rel_from_fuse(path);
        int fd = safe_openat2(rel, O_PATH | O_CLOEXEC, 0);
        if (fd < 0) {
            err = -errno;
        } else {
            if (fstat(fd, stbuf) == -1) err = -errno;
            close(fd);
        }
    }
    finish_op();
    return err;
}

static int s2_readdir(const char *path, void *buf, fuse_fill_dir_t filler,
                      off_t offset, struct fuse_file_info *fi, enum fuse_readdir_flags flags) {
    (void)offset; (void)fi; (void)flags;
    int rc = admit_op(path, PERM_RO, 0, &g.cnt_readdir_allow, &g.cnt_readdir_deny);
    if (rc < 0) return rc;

    const char *rel = rel_from_fuse(path);
    int dfd = safe_openat2(rel, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (dfd < 0) {
        int e = -errno;
        finish_op();
        return e;
    }
    DIR *dp = fdopendir(dfd);
    if (!dp) {
        int e = -errno;
        close(dfd);
        finish_op();
        return e;
    }
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        struct stat st;
        memset(&st, 0, sizeof(st));
        st.st_ino = de->d_ino;
        st.st_mode = (mode_t)de->d_type << 12;
        if (filler(buf, de->d_name, &st, 0, 0)) break;
    }
    closedir(dp);
    finish_op();
    return 0;
}

static int s2_open(const char *path, struct fuse_file_info *fi) {
    int acc = fi->flags & O_ACCMODE;
    perm_t need = (acc == O_WRONLY || (fi->flags & (O_TRUNC | O_APPEND))) ? PERM_RW : PERM_RO;
    int rc = admit_op(path, need, 0, &g.cnt_open_allow, &g.cnt_open_deny);
    if (rc < 0) return rc;

    const char *rel = rel_from_fuse(path);
    uint64_t oflags = (uint64_t)(fi->flags & ~(O_CREAT | O_EXCL));
    int fd = safe_openat2(rel, oflags, 0);
    if (fd < 0) {
        int e = -errno;
        finish_op();
        return e;
    }
    fi->fh = (uint64_t)fd;
    fi->direct_io = 1;
    finish_op();
    return 0;
}

static int s2_create(const char *path, mode_t mode, struct fuse_file_info *fi) {
    int rc = admit_op(path, PERM_RW, 0, &g.cnt_create_allow, &g.cnt_create_deny);
    if (rc < 0) return rc;

    const char *rel = rel_from_fuse(path);
    uint64_t oflags = (uint64_t)(fi->flags | O_CREAT);
    int fd = safe_openat2(rel, oflags, (uint64_t)mode);
    if (fd < 0) {
        int e = -errno;
        finish_op();
        return e;
    }
    fi->fh = (uint64_t)fd;
    fi->direct_io = 1;
    finish_op();
    return 0;
}

static int s2_read(const char *path, char *buf, size_t size, off_t offset, struct fuse_file_info *fi) {
    int rc = admit_op(path, PERM_RO, 0, &g.cnt_read_allow, &g.cnt_read_deny);
    if (rc < 0) return rc;
    ssize_t res = pread((int)fi->fh, buf, size, offset);
    int ret = (res == -1) ? -errno : (int)res;
    finish_op();
    return ret;
}

static int s2_write(const char *path, const char *buf, size_t size, off_t offset, struct fuse_file_info *fi) {
    int rc = admit_op(path, PERM_RW, 0, &g.cnt_write_allow, &g.cnt_write_deny);
    if (rc < 0) return rc;
    pthread_mutex_lock(&g.mu);
    int delay_ms = g.slow_write_ms;
    pthread_mutex_unlock(&g.mu);
    if (delay_ms > 0) {
        usleep((useconds_t)delay_ms * 1000U);
    }
    ssize_t res = pwrite((int)fi->fh, buf, size, offset);
    int ret = (res == -1) ? -errno : (int)res;
    finish_op();
    return ret;
}

static int s2_truncate(const char *path, off_t size, struct fuse_file_info *fi) {
    int rc = admit_op(path, PERM_RW, 0, NULL, &g.cnt_mut_deny);
    if (rc < 0) return rc;
    int err = 0;
    if (fi != NULL) {
        if (ftruncate((int)fi->fh, size) == -1) err = -errno;
    } else {
        const char *rel = rel_from_fuse(path);
        int fd = safe_openat2(rel, O_WRONLY | O_CLOEXEC, 0);
        if (fd < 0) {
            err = -errno;
        } else {
            if (ftruncate(fd, size) == -1) err = -errno;
            close(fd);
        }
    }
    finish_op();
    return err;
}

static int s2_fsync(const char *path, int isdatasync, struct fuse_file_info *fi) {
    int rc = admit_op(path, PERM_RW, 0, NULL, &g.cnt_mut_deny);
    if (rc < 0) return rc;
    int res = isdatasync ? fdatasync((int)fi->fh) : fsync((int)fi->fh);
    int err = (res == -1) ? -errno : 0;
    finish_op();
    return err;
}

static int s2_unlink(const char *path) {
    int rc = admit_op(path, PERM_RW, 0, NULL, &g.cnt_mut_deny);
    if (rc < 0) return rc;
    char base[512];
    int pfd = open_parent_safe(path, base);
    int err = 0;
    if (pfd < 0) {
        err = pfd;
    } else {
        if (unlinkat(pfd, base, 0) == -1) err = -errno;
        close(pfd);
    }
    finish_op();
    return err;
}

static int s2_mkdir(const char *path, mode_t mode) {
    int rc = admit_op(path, PERM_RW, 0, NULL, &g.cnt_mut_deny);
    if (rc < 0) return rc;
    char base[512];
    int pfd = open_parent_safe(path, base);
    int err = 0;
    if (pfd < 0) {
        err = pfd;
    } else {
        if (mkdirat(pfd, base, mode) == -1) err = -errno;
        close(pfd);
    }
    finish_op();
    return err;
}

static int s2_rmdir(const char *path) {
    int rc = admit_op(path, PERM_RW, 0, NULL, &g.cnt_mut_deny);
    if (rc < 0) return rc;
    char base[512];
    int pfd = open_parent_safe(path, base);
    int err = 0;
    if (pfd < 0) {
        err = pfd;
    } else {
        if (unlinkat(pfd, base, AT_REMOVEDIR) == -1) err = -errno;
        close(pfd);
    }
    finish_op();
    return err;
}

static int s2_rename(const char *from, const char *to, unsigned int flags) {
    if (flags) return -EINVAL;
    int rc1 = admit_op(from, PERM_RW, 0, NULL, &g.cnt_mut_deny);
    if (rc1 < 0) return rc1;
    int rc2 = admit_op(to, PERM_RW, 0, NULL, &g.cnt_mut_deny);
    if (rc2 < 0) {
        finish_op();
        return rc2;
    }
    char b1[512], b2[512];
    int p1 = open_parent_safe(from, b1);
    int p2 = (p1 >= 0) ? open_parent_safe(to, b2) : p1;
    int err = 0;
    if (p1 < 0) {
        err = p1;
    } else if (p2 < 0) {
        err = p2;
    } else {
        if (renameat(p1, b1, p2, b2) == -1) err = -errno;
    }
    if (p1 >= 0) close(p1);
    if (p2 >= 0) close(p2);
    finish_op();
    finish_op();
    return err;
}

static int s2_chmod(const char *path, mode_t mode, struct fuse_file_info *fi) {
    (void)fi;
    int rc = admit_op(path, PERM_RW, 0, NULL, &g.cnt_mut_deny);
    if (rc < 0) return rc;
    char base[512];
    int pfd = open_parent_safe(path, base);
    int err = 0;
    if (pfd < 0) {
        err = pfd;
    } else {
        /* Linux fchmodat rejects AT_SYMLINK_NOFOLLOW on non-symlinks with ENOTSUP on some kernels,
         * so open safely with O_NOFOLLOW|O_PATH first? No, fchmod needs real fd or openat2 O_RDONLY|O_NOFOLLOW!
         * Use safe_openat2(rel, O_RDONLY|O_CLOEXEC, 0) (which enforces RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS) + fchmod(). */
        const char *rel = rel_from_fuse(path);
        int tfd = safe_openat2(rel, O_RDONLY | O_CLOEXEC, 0);
        if (tfd < 0) {
            err = -errno;
        } else {
            if (fchmod(tfd, mode) == -1) err = -errno;
            close(tfd);
        }
        close(pfd);
    }
    finish_op();
    return err;
}

static int s2_utimens(const char *path, const struct timespec tv[2], struct fuse_file_info *fi) {
    (void)fi;
    int rc = admit_op(path, PERM_RW, 0, NULL, &g.cnt_mut_deny);
    if (rc < 0) return rc;
    char base[512];
    int pfd = open_parent_safe(path, base);
    int err = 0;
    if (pfd < 0) {
        err = pfd;
    } else {
        if (utimensat(pfd, base, tv, AT_SYMLINK_NOFOLLOW) == -1) err = -errno;
        close(pfd);
    }
    finish_op();
    return err;
}

static int s2_link(const char *from, const char *to) {
    int rc1 = admit_op(from, PERM_RW, 0, NULL, &g.cnt_mut_deny);
    if (rc1 < 0) return rc1;
    int rc2 = admit_op(to, PERM_RW, 0, NULL, &g.cnt_mut_deny);
    if (rc2 < 0) {
        finish_op();
        return rc2;
    }
    char b1[512], b2[512];
    int p1 = open_parent_safe(from, b1);
    int p2 = (p1 >= 0) ? open_parent_safe(to, b2) : p1;
    int err = 0;
    if (p1 < 0) {
        err = p1;
    } else if (p2 < 0) {
        err = p2;
    } else {
        /* linkat(..., 0) does NOT follow symlinks by default on POSIX/Linux */
        if (linkat(p1, b1, p2, b2, 0) == -1) err = -errno;
    }
    if (p1 >= 0) close(p1);
    if (p2 >= 0) close(p2);
    finish_op();
    finish_op();
    return err;
}

static int s2_release(const char *path, struct fuse_file_info *fi) {
    (void)path;
    close((int)fi->fh);
    return 0;
}

static const struct fuse_operations s2_ops = {
    .init     = s2_init,
    .getattr  = s2_getattr,
    .readdir  = s2_readdir,
    .open     = s2_open,
    .create   = s2_create,
    .read     = s2_read,
    .write    = s2_write,
    .truncate = s2_truncate,
    .fsync    = s2_fsync,
    .unlink   = s2_unlink,
    .mkdir    = s2_mkdir,
    .rmdir    = s2_rmdir,
    .rename   = s2_rename,
    .chmod    = s2_chmod,
    .utimens  = s2_utimens,
    .link     = s2_link,
    .release  = s2_release,
};

int main(int argc, char *argv[]) {
    if (argc < 5 || strcmp(argv[1], "--ctrl-fd") != 0) {
        fprintf(stderr, "Usage: %s --ctrl-fd <fd> <backing_dir> <mountpoint> [fuse opts...]\n", argv[0]);
        return 1;
    }
    g.ctrl_fd = atoi(argv[2]);
    if (g.ctrl_fd < 3) {
        fprintf(stderr, "Invalid --ctrl-fd: %d (must be >= 3)\n", g.ctrl_fd);
        return 1;
    }
    if (!realpath(argv[3], g.backing_dir)) {
        perror("realpath(backing_dir)");
        return 1;
    }
    g.backing_dirfd = open(g.backing_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (g.backing_dirfd < 0) {
        perror("open(backing_dirfd)");
        return 1;
    }
    const char *mnt = argv[4];

    char *fuse_argv[64];
    int fuse_argc = 0;
    fuse_argv[fuse_argc++] = argv[0];
    fuse_argv[fuse_argc++] = (char *)mnt;
    fuse_argv[fuse_argc++] = "-f";
    for (int i = 5; i < argc && fuse_argc < 63; i++) {
        fuse_argv[fuse_argc++] = argv[i];
    }
    int ret = fuse_main(fuse_argc, fuse_argv, &s2_ops, NULL);
    g.stop_ctrl = 1;
    close(g.backing_dirfd);
    return ret;
}
