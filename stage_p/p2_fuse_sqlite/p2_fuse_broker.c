#define FUSE_USE_VERSION 31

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
#include <dirent.h>

/*
 * Stage P.2 Minimal libfuse3 Userspace Broker
 * - Forces FOPEN_DIRECT_IO on every opened file
 * - Explicitly disables kernel FUSE passthrough (FUSE_CAP_PASSTHROUGH)
 * - Negotiates FUSE_CAP_DIRECT_IO_ALLOW_MMAP (Linux 6.6+ / 7.0) when available
 *   (toggleable via --no-allow-mmap to test SQLite WAL failure without it)
 * - Gates read/write/fsync/truncate/open/create/unlink/rename on an Epoch + Mode
 *   control plane over a local Unix domain socket:
 *       SET <epoch> <ALLOW|DENY|HOLD>
 *       STATS
 * - Modes:
 *     ALLOW: permit FUSE I/O
 *     DENY : Fail-Fast EACCES without closing underlying backing fd (preserves handle!)
 *     HOLD : Block incoming read/write until mode switches back to ALLOW (Execution-Time Gating;
 *            configurable timeout to detect deadlocks!)
 */

typedef enum {
    MODE_ALLOW = 0,
    MODE_DENY  = 1,
    MODE_HOLD  = 2,
} gate_mode_t;

static struct {
    char backing_dir[4096];
    char ctrl_sock[4096];
    int  allow_mmap_flag;
    int  hold_timeout_ms;
    int  capable_direct_io_mmap;
    int  enabled_direct_io_mmap;
    int  capable_passthrough;

    pthread_mutex_t mu;
    pthread_cond_t  cv;
    uint64_t        epoch;
    gate_mode_t     mode;
    int             stop_ctrl;

    /* Counters */
    uint64_t cnt_open;
    uint64_t cnt_read_allow;
    uint64_t cnt_read_deny;
    uint64_t cnt_read_held;
    uint64_t cnt_read_hold_timeout;
    uint64_t cnt_write_allow;
    uint64_t cnt_write_deny;
    uint64_t cnt_write_held;
    uint64_t cnt_write_hold_timeout;
} g = {
    .allow_mmap_flag = 1,
    .hold_timeout_ms = 2000,
    .mu = PTHREAD_MUTEX_INITIALIZER,
    .cv = PTHREAD_COND_INITIALIZER,
    .epoch = 1,
    .mode = MODE_ALLOW,
};

static void full_path(char out[4096], const char *rel) {
    if (strcmp(rel, "/") == 0) {
        snprintf(out, 4096, "%s", g.backing_dir);
    } else {
        snprintf(out, 4096, "%s%s", g.backing_dir, rel);
    }
}

/* Returns 0 if allowed, -EACCES if denied, -ETIMEDOUT if held & timed out */
static int check_gate(int is_write) {
    pthread_mutex_lock(&g.mu);
    if (g.mode == MODE_ALLOW) {
        if (is_write) g.cnt_write_allow++; else g.cnt_read_allow++;
        pthread_mutex_unlock(&g.mu);
        return 0;
    }
    if (g.mode == MODE_DENY) {
        if (is_write) g.cnt_write_deny++; else g.cnt_read_deny++;
        pthread_mutex_unlock(&g.mu);
        return -EACCES;
    }
    /* MODE_HOLD: Execution-Time Gating (explicitly records held count) */
    if (is_write) g.cnt_write_held++; else g.cnt_read_held++;
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec  += g.hold_timeout_ms / 1000;
    ts.tv_nsec += (g.hold_timeout_ms % 1000) * 1000000L;
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec++;
        ts.tv_nsec -= 1000000000L;
    }
    while (g.mode == MODE_HOLD) {
        int rc = pthread_cond_timedwait(&g.cv, &g.mu, &ts);
        if (rc == ETIMEDOUT) {
            if (is_write) g.cnt_write_hold_timeout++; else g.cnt_read_hold_timeout++;
            pthread_mutex_unlock(&g.mu);
            return -EACCES;
        }
    }
    if (g.mode == MODE_ALLOW) {
        if (is_write) g.cnt_write_allow++; else g.cnt_read_allow++;
        pthread_mutex_unlock(&g.mu);
        return 0;
    }
    if (is_write) g.cnt_write_deny++; else g.cnt_read_deny++;
    pthread_mutex_unlock(&g.mu);
    return -EACCES;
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
        char buf[512];
        ssize_t n = read(cfd, buf, sizeof(buf) - 1);
        if (n > 0) {
            buf[n] = '\0';
            char resp[1024];
            if (strncmp(buf, "SET ", 4) == 0) {
                unsigned long long ep = 0;
                char mstr[32] = {0};
                if (sscanf(buf + 4, "%llu %31s", &ep, mstr) == 2) {
                    pthread_mutex_lock(&g.mu);
                    g.epoch = (uint64_t)ep;
                    if (strcmp(mstr, "ALLOW") == 0) g.mode = MODE_ALLOW;
                    else if (strcmp(mstr, "HOLD") == 0) g.mode = MODE_HOLD;
                    else g.mode = MODE_DENY;
                    pthread_cond_broadcast(&g.cv);
                    pthread_mutex_unlock(&g.mu);
                    snprintf(resp, sizeof(resp), "OK epoch=%llu mode=%s\n", ep, mstr);
                } else {
                    snprintf(resp, sizeof(resp), "ERR bad SET\n");
                }
            } else if (strncmp(buf, "STATS", 5) == 0) {
                pthread_mutex_lock(&g.mu);
                snprintf(resp, sizeof(resp),
                    "{\"epoch\":%llu,\"mode\":%d,\"capable_direct_io_mmap\":%d,"
                    "\"enabled_direct_io_mmap\":%d,\"capable_passthrough\":%d,"
                    "\"cnt_open\":%llu,\"cnt_read_allow\":%llu,\"cnt_read_deny\":%llu,"
                    "\"cnt_read_held\":%llu,\"cnt_read_hold_timeout\":%llu,"
                    "\"cnt_write_allow\":%llu,\"cnt_write_deny\":%llu,"
                    "\"cnt_write_held\":%llu,\"cnt_write_hold_timeout\":%llu}\n",
                    (unsigned long long)g.epoch, (int)g.mode,
                    g.capable_direct_io_mmap, g.enabled_direct_io_mmap, g.capable_passthrough,
                    (unsigned long long)g.cnt_open,
                    (unsigned long long)g.cnt_read_allow, (unsigned long long)g.cnt_read_deny,
                    (unsigned long long)g.cnt_read_held, (unsigned long long)g.cnt_read_hold_timeout,
                    (unsigned long long)g.cnt_write_allow, (unsigned long long)g.cnt_write_deny,
                    (unsigned long long)g.cnt_write_held, (unsigned long long)g.cnt_write_hold_timeout);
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

static void *p2_init(struct fuse_conn_info *conn, struct fuse_config *cfg) {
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
    if (g.allow_mmap_flag && g.capable_direct_io_mmap) {
        conn->want |= FUSE_CAP_DIRECT_IO_ALLOW_MMAP;
        g.enabled_direct_io_mmap = 1;
    } else {
        conn->want &= ~FUSE_CAP_DIRECT_IO_ALLOW_MMAP;
        g.enabled_direct_io_mmap = 0;
    }
#endif
    /* Keep local VFS POSIX/flock locking enabled in-kernel for single-host SQLite */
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

static int p2_getattr(const char *path, struct stat *stbuf, struct fuse_file_info *fi) {
    int res;
    if (fi != NULL) {
        res = fstat((int)fi->fh, stbuf);
    } else {
        char fp[4096];
        full_path(fp, path);
        res = lstat(fp, stbuf);
    }
    return (res == -1) ? -errno : 0;
}

static int p2_readdir(const char *path, void *buf, fuse_fill_dir_t filler,
                      off_t offset, struct fuse_file_info *fi, enum fuse_readdir_flags flags) {
    (void)offset; (void)fi; (void)flags;
    char fp[4096];
    full_path(fp, path);
    DIR *dp = opendir(fp);
    if (!dp) return -errno;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        struct stat st;
        memset(&st, 0, sizeof(st));
        st.st_ino = de->d_ino;
        st.st_mode = de->d_type << 12;
        if (filler(buf, de->d_name, &st, 0, 0)) break;
    }
    closedir(dp);
    return 0;
}

static int p2_open(const char *path, struct fuse_file_info *fi) {
    int rc = check_gate((fi->flags & (O_WRONLY | O_RDWR)) ? 1 : 0);
    if (rc < 0) return rc;
    char fp[4096];
    full_path(fp, path);
    int fd = open(fp, fi->flags);
    if (fd == -1) return -errno;
    fi->fh = (uint64_t)fd;
    fi->direct_io = 1;
    pthread_mutex_lock(&g.mu);
    g.cnt_open++;
    pthread_mutex_unlock(&g.mu);
    return 0;
}

static int p2_create(const char *path, mode_t mode, struct fuse_file_info *fi) {
    int rc = check_gate(1);
    if (rc < 0) return rc;
    char fp[4096];
    full_path(fp, path);
    int fd = open(fp, fi->flags, mode);
    if (fd == -1) return -errno;
    fi->fh = (uint64_t)fd;
    fi->direct_io = 1;
    pthread_mutex_lock(&g.mu);
    g.cnt_open++;
    pthread_mutex_unlock(&g.mu);
    return 0;
}

static int p2_read(const char *path, char *buf, size_t size, off_t offset, struct fuse_file_info *fi) {
    (void)path;
    int rc = check_gate(0);
    if (rc < 0) return rc;
    ssize_t res = pread((int)fi->fh, buf, size, offset);
    return (res == -1) ? -errno : (int)res;
}

static int p2_write(const char *path, const char *buf, size_t size, off_t offset, struct fuse_file_info *fi) {
    (void)path;
    int rc = check_gate(1);
    if (rc < 0) return rc;
    ssize_t res = pwrite((int)fi->fh, buf, size, offset);
    return (res == -1) ? -errno : (int)res;
}

static int p2_truncate(const char *path, off_t size, struct fuse_file_info *fi) {
    int rc = check_gate(1);
    if (rc < 0) return rc;
    int res;
    if (fi != NULL) {
        res = ftruncate((int)fi->fh, size);
    } else {
        char fp[4096];
        full_path(fp, path);
        res = truncate(fp, size);
    }
    return (res == -1) ? -errno : 0;
}

static int p2_fsync(const char *path, int isdatasync, struct fuse_file_info *fi) {
    (void)path;
    int rc = check_gate(1);
    if (rc < 0) return rc;
    int res = isdatasync ? fdatasync((int)fi->fh) : fsync((int)fi->fh);
    return (res == -1) ? -errno : 0;
}

static int p2_unlink(const char *path) {
    int rc = check_gate(1);
    if (rc < 0) return rc;
    char fp[4096];
    full_path(fp, path);
    return (unlink(fp) == -1) ? -errno : 0;
}

static int p2_mkdir(const char *path, mode_t mode) {
    int rc = check_gate(1);
    if (rc < 0) return rc;
    char fp[4096];
    full_path(fp, path);
    return (mkdir(fp, mode) == -1) ? -errno : 0;
}

static int p2_rmdir(const char *path) {
    int rc = check_gate(1);
    if (rc < 0) return rc;
    char fp[4096];
    full_path(fp, path);
    return (rmdir(fp) == -1) ? -errno : 0;
}

static int p2_rename(const char *from, const char *to, unsigned int flags) {
    if (flags) return -EINVAL;
    int rc = check_gate(1);
    if (rc < 0) return rc;
    char f1[4096], f2[4096];
    full_path(f1, from);
    full_path(f2, to);
    return (rename(f1, f2) == -1) ? -errno : 0;
}

static int p2_release(const char *path, struct fuse_file_info *fi) {
    (void)path;
    close((int)fi->fh);
    return 0;
}

static const struct fuse_operations p2_ops = {
    .init     = p2_init,
    .getattr  = p2_getattr,
    .readdir  = p2_readdir,
    .open     = p2_open,
    .create   = p2_create,
    .read     = p2_read,
    .write    = p2_write,
    .truncate = p2_truncate,
    .fsync    = p2_fsync,
    .unlink   = p2_unlink,
    .mkdir    = p2_mkdir,
    .rmdir    = p2_rmdir,
    .rename   = p2_rename,
    .release  = p2_release,
};

int main(int argc, char *argv[]) {
    if (argc < 4) {
        fprintf(stderr, "Usage: %s <backing_dir> <ctrl_sock> <mountpoint> [--no-allow-mmap] [fuse opts...]\n", argv[0]);
        return 1;
    }
    if (!realpath(argv[1], g.backing_dir)) {
        perror("realpath(backing_dir)");
        return 1;
    }
    snprintf(g.ctrl_sock, sizeof(g.ctrl_sock), "%s", argv[2]);

    /* Build argv for fuse_main: argv[0], mountpoint, -f, plus extra opts */
    char *fuse_argv[64];
    int fuse_argc = 0;
    fuse_argv[fuse_argc++] = argv[0];
    fuse_argv[fuse_argc++] = argv[3];
    fuse_argv[fuse_argc++] = "-f";
    for (int i = 4; i < argc && fuse_argc < 63; i++) {
        if (strcmp(argv[i], "--no-allow-mmap") == 0) {
            g.allow_mmap_flag = 0;
        } else {
            fuse_argv[fuse_argc++] = argv[i];
        }
    }
    int ret = fuse_main(fuse_argc, fuse_argv, &p2_ops, NULL);
    g.stop_ctrl = 1;
    return ret;
}
