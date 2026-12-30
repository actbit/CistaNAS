#ifndef CISTANAS_V8_MACFUSE54_ABI_H
#define CISTANAS_V8_MACFUSE54_ABI_H

/* This translation boundary uses the actual vendor header, not a C# layout
 * inferred from a Linux build. It neither mounts nor loads a driver. */
#if !defined(__APPLE__)
#error This ABI is for Darwin only
#endif
#define FUSE_USE_VERSION 31
/* macFUSE documents the standard libfuse API as an explicit build-time
 * choice. Use it consistently in both qualification and the callback table;
 * no casts between Darwin-extension and standard callback signatures. */
#define FUSE_DARWIN_ENABLE_EXTENSIONS 0
#include <fuse.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#if FUSE_MAJOR_VERSION != 3
#error macFUSE libfuse3 headers required
#endif

/* Stable bits for the managed caller. These are not the Darwin native flags. */
enum cistanas_mac_open {
    CISTA_OPEN_READ = 1, CISTA_OPEN_WRITE = 2, CISTA_OPEN_CREATE = 4,
    CISTA_OPEN_EXCLUSIVE = 8, CISTA_OPEN_TRUNCATE = 16, CISTA_OPEN_APPEND = 32
};

static inline int cistanas_mac_open_mode(int flags, int creating, uint32_t *mode)
{
    if (mode == NULL || (creating != 0 && creating != 1)) return -EINVAL;
    uint32_t value = 0;
    switch (flags & O_ACCMODE) {
    case O_RDONLY: value = CISTA_OPEN_READ; break;
    case O_WRONLY: value = CISTA_OPEN_WRITE; break;
    case O_RDWR: value = CISTA_OPEN_READ | CISTA_OPEN_WRITE; break;
    default: return -EINVAL;
    }
    if (creating) value |= CISTA_OPEN_CREATE;
    if (creating && (flags & O_EXCL)) value |= CISTA_OPEN_EXCLUSIVE;
    if (flags & O_TRUNC) value |= CISTA_OPEN_TRUNCATE;
    if (flags & O_APPEND) value |= CISTA_OPEN_APPEND;
    /* Do not silently convert an unexpected exclusive existing open to a
     * replacement, or treat a read-only truncate as a mutation. */
    if ((!creating && (flags & O_CREAT) && (flags & O_EXCL)) ||
        ((value & (CISTA_OPEN_CREATE | CISTA_OPEN_TRUNCATE)) &&
         !(value & CISTA_OPEN_WRITE))) return -EINVAL;
    *mode = value;
    return 0;
}

static inline int cistanas_mac_private_file_info(struct fuse_file_info *fi, uint64_t handle)
{
    if (fi == NULL || handle == 0) return -EINVAL;
    fi->fh = handle;
    fi->direct_io = 1;
    fi->keep_cache = 0;
    fi->nonseekable = 0;
    return 0;
}

static inline void cistanas_mac_private_config(struct fuse_conn_info *conn, struct fuse_config *cfg)
{
    cfg->direct_io = 1;
    cfg->kernel_cache = 0;
    cfg->auto_cache = 0;
    cfg->attr_timeout = 0;
    cfg->entry_timeout = 0;
    cfg->negative_timeout = 0;
#ifdef FUSE_CAP_WRITEBACK_CACHE
    conn->want &= ~FUSE_CAP_WRITEBACK_CACHE;
#endif
#ifdef FUSE_CAP_SPLICE_READ
    conn->want &= ~FUSE_CAP_SPLICE_READ;
#endif
    (void)conn;
}

static inline int cistanas_mac_private_stat(struct stat *st, int directory, int64_t size,
                                           int64_t created, int64_t modified, int read_only)
{
    if (st == NULL || size < 0 || (directory != 0 && directory != 1) ||
        (read_only != 0 && read_only != 1)) return -EINVAL;
    memset(st, 0, sizeof(*st));
    st->st_mode = (directory ? S_IFDIR | S_IRUSR | S_IXUSR : S_IFREG | S_IRUSR)
        | (read_only ? 0 : S_IWUSR);
    st->st_nlink = directory ? 2 : 1;
    st->st_uid = geteuid();
    st->st_gid = getegid();
    st->st_size = directory ? 0 : size;
    st->st_blocks = (size / 512) + ((size % 512) != 0);
    st->st_blksize = 4096;
    st->st_atimespec.tv_sec = modified;
    st->st_mtimespec.tv_sec = modified;
    st->st_ctimespec.tv_sec = modified;
    st->st_birthtimespec.tv_sec = created;
    return 0;
}

/* This native write callback adapter preserves exactly the small (1-14 byte)
 * and unaligned payloads; do not round the byte count to blocks. The callback
 * returns zero only after the managed writer accepts exactly those bytes. */
typedef int (*cistanas_mac_write_cb)(void *, uint64_t, const void *, uint32_t, int64_t);
static inline int cistanas_mac_forward_write(cistanas_mac_write_cb write_cb, void *context,
    const char *buffer, size_t size, off_t offset, struct fuse_file_info *fi)
{
    if (write_cb == NULL || fi == NULL || fi->fh == 0 || offset < 0 ||
        size > INT_MAX || (size != 0 && buffer == NULL)) return -EINVAL;
    if (size == 0) return 0;
    int status = write_cb(context, fi->fh, buffer, (uint32_t)size, (int64_t)offset);
    if (status != 0) return status < 0 ? status : -EIO;
    return (int)size;
}
#endif
