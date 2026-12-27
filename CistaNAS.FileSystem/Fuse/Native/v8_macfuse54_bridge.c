/* Header-derived Darwin callback table for an explicitly verified V8 owner
 * writer. This source is not installed or activated until native macFUSE
 * mount/unmount and independent byte verification are qualified on a Mac. */
#include "v8_macfuse54_abi.h"
#include <pthread.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <stdlib.h>
#include <sys/statvfs.h>

#define CISTA_MAC54_ABI 1u
#define CISTA_MAC54_MAX_IO (1024u * 1024u)

/* Only these stable types cross the managed boundary. Native errno, stat,
 * file_info, config, and rename flags are translated with vendor headers. */
enum cista_mac54_status {
    CISTA_OK = 0, CISTA_IO = 1, CISTA_NOT_FOUND = 2, CISTA_EXISTS = 3,
    CISTA_NOT_EMPTY = 4, CISTA_TOO_LARGE = 5, CISTA_NAME_TOO_LONG = 6,
    CISTA_NOT_SUPPORTED = 7, CISTA_CONFLICT = 8, CISTA_IS_DIR = 9,
    CISTA_ACCESS = 10, CISTA_INVALID = 11, CISTA_BAD_HANDLE = 12
};
struct cista_mac54_attr {
    int64_t size, created_seconds, modified_seconds;
    uint32_t directory, reserved;
};
typedef int (*cista_mac54_emit)(void *, const char *, const struct cista_mac54_attr *, int64_t);
struct cista_mac54_callbacks {
    uint32_t abi, reserved;
    void *user;
    int (*getattr)(void *, const char *, uint64_t, struct cista_mac54_attr *);
    int (*open)(void *, const char *, uint32_t, uint64_t *);
    int (*read)(void *, uint64_t, void *, uint32_t, int64_t, uint32_t *);
    int (*write)(void *, uint64_t, const void *, uint32_t, int64_t);
    int (*flush)(void *, uint64_t);
    int (*fsync)(void *, uint64_t);
    int (*release)(void *, uint64_t);
    int (*truncate)(void *, const char *, uint64_t, int64_t);
    int (*mkdir)(void *, const char *);
    int (*unlink)(void *, const char *);
    int (*rmdir)(void *, const char *);
    int (*rename)(void *, const char *, const char *, uint32_t);
    int (*readdir)(void *, const char *, int64_t, cista_mac54_emit, void *);
    int (*capacity)(void *, uint64_t *, uint64_t *);
    void (*ready)(void *);
};
struct cista_mac54_session {
    struct cista_mac54_callbacks cb;
    pthread_mutex_t lock;
    struct fuse *active;
    int stopped, running, mounted;
};

static int native_status(int status) {
    switch (status) {
    case CISTA_OK: return 0;
    case CISTA_NOT_FOUND: return -ENOENT;
    case CISTA_EXISTS: return -EEXIST;
    case CISTA_NOT_EMPTY: return -ENOTEMPTY;
    case CISTA_TOO_LARGE: return -EFBIG;
    case CISTA_NAME_TOO_LONG: return -ENAMETOOLONG;
    case CISTA_NOT_SUPPORTED: return -ENOTSUP;
    case CISTA_CONFLICT: return -EBUSY;
    case CISTA_IS_DIR: return -EISDIR;
    case CISTA_ACCESS: return -EACCES;
    case CISTA_INVALID: return -EINVAL;
    case CISTA_BAD_HANDLE: return -EBADF;
    default: return -EIO;
    }
}
static struct cista_mac54_session *session(void) {
    struct fuse_context *context = fuse_get_context();
    return context ? context->private_data : NULL;
}
static int stat_for(struct cista_mac54_session *s, const char *path, uint64_t handle, struct stat *st) {
    struct cista_mac54_attr a = {0};
    if (!s || !st || (!path && !handle)) return -EINVAL;
    int result = native_status(s->cb.getattr(s->cb.user, path, handle, &a));
    if (result) return result;
    if (a.reserved || a.directory > 1) return -EIO;
    return cistanas_mac_private_stat(st, (int)a.directory, a.size,
        a.created_seconds, a.modified_seconds, 0);
}
static int cb_getattr(const char *path, struct stat *st, struct fuse_file_info *fi) {
    return stat_for(session(), path, fi ? fi->fh : 0, st);
}
static int open_for(const char *path, struct fuse_file_info *fi, int creating) {
    struct cista_mac54_session *s = session();
    uint64_t handle = 0;
    uint32_t mode;
    if (!s || !path || !fi) return -EINVAL;
    int result = cistanas_mac_open_mode(fi->flags, creating, &mode);
    if (result) return result;
    result = native_status(s->cb.open(s->cb.user, path, mode, &handle));
    if (result) return result;
    result = cistanas_mac_private_file_info(fi, handle);
    if (result && handle) (void)s->cb.release(s->cb.user, handle);
    return result;
}
static int cb_open(const char *p, struct fuse_file_info *fi) { return open_for(p, fi, 0); }
static int cb_create(const char *p, mode_t m, struct fuse_file_info *fi) {
    (void)m; return open_for(p, fi, 1);
}
static int cb_read(const char *path, char *buffer, size_t size, off_t offset, struct fuse_file_info *fi) {
    (void)path;
    struct cista_mac54_session *s = session();
    uint32_t count = 0;
    if (!s || !fi || !fi->fh) return -EBADF;
    if (offset < 0 || (size && !buffer)) return -EINVAL;
    if (size > INT_MAX || (uint64_t)size > (uint64_t)(INT64_MAX - offset)) return -EINVAL;
    size_t done = 0;
    /* Split large kernel requests rather than manufacturing an early EOF.
     * Each managed allocation remains bounded, and only authenticated bytes
     * can be returned; propagate any error rather than reporting success. */
    while (done < size) {
        uint32_t request = (uint32_t)((size - done) > CISTA_MAC54_MAX_IO ? CISTA_MAC54_MAX_IO : (size - done));
        count = 0;
        int result = native_status(s->cb.read(s->cb.user, fi->fh, buffer + done, request,
            (int64_t)offset + (int64_t)done, &count));
        if (result) return result;
        if (count > request) return -EIO;
        done += count;
        if (count < request) break;
    }
    return (int)done;
}
static int write_forward(void *ctx, uint64_t handle, const void *buffer, uint32_t size, int64_t offset) {
    struct cista_mac54_session *s = ctx;
    return native_status(s->cb.write(s->cb.user, handle, buffer, size, offset));
}
static int cb_write(const char *path, const char *buffer, size_t size, off_t offset, struct fuse_file_info *fi) {
    (void)path;
    struct cista_mac54_session *s = session();
    if (!s || !fi || !fi->fh) return -EBADF;
    if (size > CISTA_MAC54_MAX_IO) return -EFBIG;
    return cistanas_mac_forward_write(write_forward, s, buffer, size, offset, fi);
}
static int cb_flush(const char *path, struct fuse_file_info *fi) {
    (void)path; struct cista_mac54_session *s = session();
    return s && fi && fi->fh ? native_status(s->cb.flush(s->cb.user, fi->fh)) : -EBADF;
}
static int cb_fsync(const char *path, int data_only, struct fuse_file_info *fi) {
    (void)path; (void)data_only; struct cista_mac54_session *s = session();
    return s && fi && fi->fh ? native_status(s->cb.fsync(s->cb.user, fi->fh)) : -EBADF;
}
static int cb_release(const char *path, struct fuse_file_info *fi) {
    (void)path; struct cista_mac54_session *s = session();
    if (!s || !fi) return -EBADF;
    uint64_t handle = fi->fh; fi->fh = 0;
    return handle ? native_status(s->cb.release(s->cb.user, handle)) : 0;
}
static int cb_truncate(const char *path, off_t length, struct fuse_file_info *fi) {
    struct cista_mac54_session *s = session();
    uint64_t handle = fi ? fi->fh : 0;
    if (!s || length < 0 || (!path && !handle)) return -EINVAL;
    return native_status(s->cb.truncate(s->cb.user, path, handle, length));
}
static int cb_mkdir(const char *path, mode_t mode) {
    (void)mode; struct cista_mac54_session *s = session();
    return s && path ? native_status(s->cb.mkdir(s->cb.user, path)) : -EINVAL;
}
static int cb_unlink(const char *path) {
    struct cista_mac54_session *s = session();
    return s && path ? native_status(s->cb.unlink(s->cb.user, path)) : -EINVAL;
}
static int cb_rmdir(const char *path) {
    struct cista_mac54_session *s = session();
    return s && path ? native_status(s->cb.rmdir(s->cb.user, path)) : -EINVAL;
}
static int cb_rename(const char *from, const char *to, unsigned int flags) {
    struct cista_mac54_session *s = session();
    uint32_t replace = 1;
    if (!s || !from || !to) return -EINVAL;
    if (flags) {
#ifdef RENAME_NOREPLACE
        if (flags == RENAME_NOREPLACE) replace = 0;
        else return -ENOTSUP;
#else
        return -ENOTSUP;
#endif
    }
    return native_status(s->cb.rename(s->cb.user, from, to, replace));
}
struct fill_state { void *buffer; fuse_fill_dir_t filler; };
static int emit_entry(void *state, const char *name, const struct cista_mac54_attr *attr, int64_t next) {
    struct fill_state *f = state;
    struct stat st;
    if (!f || !name || !attr || attr->directory > 1 || attr->reserved || next <= 0) return -1;
    if (cistanas_mac_private_stat(&st, (int)attr->directory, attr->size,
        attr->created_seconds, attr->modified_seconds, 0)) return -1;
    return f->filler(f->buffer, name, &st, next, 0) ? 1 : 0;
}
static int cb_opendir(const char *path, struct fuse_file_info *fi) {
    (void)fi; struct stat st;
    int result = stat_for(session(), path, 0, &st);
    return result ? result : (S_ISDIR(st.st_mode) ? 0 : -ENOTDIR);
}
static int cb_readdir(const char *path, void *buffer, fuse_fill_dir_t filler, off_t offset,
                      struct fuse_file_info *fi, enum fuse_readdir_flags flags) {
    (void)fi; (void)flags;
    struct cista_mac54_session *s = session();
    struct fill_state fill = {buffer, filler};
    if (!s || !path || !buffer || !filler || offset < 0) return -EINVAL;
    return native_status(s->cb.readdir(s->cb.user, path, offset, emit_entry, &fill));
}
static int cb_releasedir(const char *path, struct fuse_file_info *fi) { (void)path; (void)fi; return 0; }
static int cb_access(const char *path, int mode) {
    struct stat st; int result = stat_for(session(), path, 0, &st);
    if (result) return result;
    return (mode & X_OK) && !S_ISDIR(st.st_mode) ? -EACCES : 0;
}
static int cb_statfs(const char *path, struct statvfs *out) {
    (void)path; struct cista_mac54_session *s = session();
    uint64_t total = 0, available = 0;
    if (!s || !out) return -EINVAL;
    int result = native_status(s->cb.capacity(s->cb.user, &total, &available));
    if (result) return result;
    if (available > total) return -EIO;
    memset(out, 0, sizeof(*out));
    out->f_bsize = out->f_frsize = 4096;
    out->f_blocks = total / 4096;
    out->f_bfree = out->f_bavail = available / 4096;
    out->f_namemax = 255;
    return 0;
}
static void *cb_init(struct fuse_conn_info *conn, struct fuse_config *cfg) {
    struct cista_mac54_session *s = session();
    cistanas_mac_private_config(conn, cfg);
    if (conn->max_write > CISTA_MAC54_MAX_IO) conn->max_write = CISTA_MAC54_MAX_IO;
    if (s) s->cb.ready(s->cb.user);
    return s;
}
static void cb_destroy(void *data) { (void)data; /* No implicit publish. */ }

static const struct fuse_operations operations = {
    .getattr = cb_getattr, .open = cb_open, .create = cb_create,
    .read = cb_read, .write = cb_write, .flush = cb_flush, .fsync = cb_fsync, .release = cb_release,
    .truncate = cb_truncate, .mkdir = cb_mkdir, .unlink = cb_unlink, .rmdir = cb_rmdir,
    .rename = cb_rename, .opendir = cb_opendir, .readdir = cb_readdir, .releasedir = cb_releasedir,
    .access = cb_access, .statfs = cb_statfs, .init = cb_init, .destroy = cb_destroy
};

struct cista_mac54_session *cistanas_mac54_create(const struct cista_mac54_callbacks *cb, size_t size) {
    if (!cb || size != sizeof(*cb) || cb->abi != CISTA_MAC54_ABI || cb->reserved ||
        !cb->getattr || !cb->open || !cb->read || !cb->write || !cb->flush ||
        !cb->fsync || !cb->release || !cb->truncate || !cb->mkdir || !cb->unlink ||
        !cb->rmdir || !cb->rename || !cb->readdir || !cb->capacity || !cb->ready) return NULL;
    struct cista_mac54_session *s = calloc(1, sizeof(*s));
    if (!s) return NULL;
    s->cb = *cb;
    if (pthread_mutex_init(&s->lock, NULL)) { free(s); return NULL; }
    return s;
}
/* Exercise the real copied delegate table against the exact linked library.
 * This qualification entry point cannot attach, enter a FUSE loop, or
 * signal readiness. The vendor library is userspace-only in this test. */
int cistanas_mac54_qualify(struct cista_mac54_session *s, const char *expected_library,
                           const char *expected_framework) {
    if (!s || !expected_library || expected_library[0] != '/' ||
        !expected_framework || expected_framework[0] != '/') return -EINVAL;
    Dl_info information = {0};
    char actual[PATH_MAX], expected[PATH_MAX];
    if (!dladdr((const void *)(uintptr_t)fuse_version, &information) || !information.dli_fname ||
        !realpath(information.dli_fname, actual) || !realpath(expected_library, expected) ||
        strcmp(actual, expected) != 0) return -ESTALE;
    if (fuse_version() != FUSE_MAJOR_VERSION * 100 + FUSE_MINOR_VERSION) return -ENOTSUP;
    if (!realpath(expected_framework, expected)) return -ENOENT;
    /* An exact libfuse3 may still resolve the companion framework from the
     * host. Require the extracted, verified package's own companion image. */
    int framework_found = 0;
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; ++i) {
        const char *image = _dyld_get_image_name(i);
        if (image && realpath(image, actual) && strcmp(actual, expected) == 0) {
            framework_found = 1;
            break;
        }
    }
    if (!framework_found) return -ENOENT;
    pthread_mutex_lock(&s->lock);
    int unavailable = s->running || s->stopped;
    pthread_mutex_unlock(&s->lock);
    if (unavailable) return -ECANCELED;
    /* Use the same real Darwin stat construction as the mount callbacks. */
    struct stat root;
    int result = stat_for(s, "/", 0, &root);
    if (result) return result;
    if (!S_ISDIR(root.st_mode) || (root.st_mode & 0777) != 0700 || root.st_uid != geteuid()) return -EIO;
    uint64_t total = 0, available = 0;
    result = native_status(s->cb.capacity(s->cb.user, &total, &available));
    if (result) return result;
    if (!total || available > total) return -EIO;
    return 0;
}

/* Called only with a verified private empty mount from the managed owner
 * lifecycle. No fuse_main daemonization or global signal-handler install. */
int cistanas_mac54_run(struct cista_mac54_session *s, const char *mount) {
    if (!s || !mount || mount[0] != '/') return -EINVAL;
    if (fuse_version() != FUSE_MAJOR_VERSION * 100 + FUSE_MINOR_VERSION) return -ENOTSUP;
    pthread_mutex_lock(&s->lock);
    if (s->running || s->stopped) { pthread_mutex_unlock(&s->lock); return -ECANCELED; }
    s->running = 1;
    pthread_mutex_unlock(&s->lock);
    char *argv[] = {"cistanas-v8-macos-writer", "-o", "rw,nodev,nosuid,noexec,attr_timeout=0,entry_timeout=0,negative_timeout=0"};
    struct fuse_args args = FUSE_ARGS_INIT(3, argv);
    struct fuse *f = fuse_new(&args, &operations, sizeof(operations), s);
    fuse_opt_free_args(&args);
    int result = -EIO;
    if (!f) goto done;
    pthread_mutex_lock(&s->lock);
    s->active = f;
    int canceled = s->stopped;
    pthread_mutex_unlock(&s->lock);
    if (canceled) { result = -ECANCELED; goto destroy; }
    if (fuse_mount(f, mount) != 0) goto destroy;
    pthread_mutex_lock(&s->lock);
    s->mounted = 1;
    canceled = s->stopped;
    pthread_mutex_unlock(&s->lock);
    result = canceled ? -ECANCELED : fuse_loop(f);
    pthread_mutex_lock(&s->lock);
    s->mounted = 0;
    pthread_mutex_unlock(&s->lock);
    fuse_unmount(f);
destroy:
    pthread_mutex_lock(&s->lock);
    s->active = NULL;
    pthread_mutex_unlock(&s->lock);
    fuse_destroy(f);
done:
    pthread_mutex_lock(&s->lock);
    s->running = 0;
    s->stopped = 1; /* Single-use session. */
    pthread_mutex_unlock(&s->lock);
    return result;
}
void cistanas_mac54_stop(struct cista_mac54_session *s) {
    if (!s) return;
    pthread_mutex_lock(&s->lock);
    s->stopped = 1;
    if (s->active && s->mounted) fuse_exit(s->active);
    pthread_mutex_unlock(&s->lock);
}
/* The caller must join the run worker before destroy and serialize stop vs free. */
int cistanas_mac54_free(struct cista_mac54_session *s) {
    if (!s) return 0;
    pthread_mutex_lock(&s->lock);
    int busy = s->running;
    pthread_mutex_unlock(&s->lock);
    if (busy) return -EBUSY;
    pthread_mutex_destroy(&s->lock);
    free(s);
    return 0;
}
