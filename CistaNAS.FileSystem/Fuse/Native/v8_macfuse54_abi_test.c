#include "v8_macfuse54_abi.h"
#include <stdio.h>
#include <stdlib.h>

#define REQUIRE(c) do { if (!(c)) { fprintf(stderr, "Darwin ABI assertion at %d\n", __LINE__); return 1; } } while (0)

struct expected_write { unsigned char bytes[14]; uint32_t length; int64_t offset; int calls; };
static int check_write(void *state, uint64_t handle, const void *bytes, uint32_t length, int64_t offset)
{
    struct expected_write *e = state;
    if (!e || handle != UINT64_C(0x0102030405060708) || length != e->length ||
        offset != e->offset || memcmp(bytes, e->bytes, length)) return -EIO;
    e->calls++;
    return 0;
}

int main(void)
{
    uint32_t mode = 0;
    REQUIRE(cistanas_mac_open_mode(O_RDWR | O_CREAT | O_EXCL | O_TRUNC | O_APPEND, 1, &mode) == 0);
    REQUIRE(mode == (CISTA_OPEN_READ | CISTA_OPEN_WRITE | CISTA_OPEN_CREATE |
        CISTA_OPEN_EXCLUSIVE | CISTA_OPEN_TRUNCATE | CISTA_OPEN_APPEND));
    REQUIRE(cistanas_mac_open_mode(O_WRONLY | O_APPEND, 0, &mode) == 0);
    REQUIRE(mode == (CISTA_OPEN_WRITE | CISTA_OPEN_APPEND));
    REQUIRE(cistanas_mac_open_mode(O_RDONLY, 0, &mode) == 0 && mode == CISTA_OPEN_READ);
    REQUIRE(cistanas_mac_open_mode(O_RDONLY | O_TRUNC, 0, &mode) == -EINVAL);
    REQUIRE(cistanas_mac_open_mode(O_WRONLY | O_CREAT | O_EXCL, 0, &mode) == -EINVAL);

    struct fuse_file_info fi = {0};
    fi.keep_cache = 1;
    fi.nonseekable = 1;
    REQUIRE(cistanas_mac_private_file_info(&fi, UINT64_C(0x0102030405060708)) == 0);
    REQUIRE(fi.direct_io == 1 && fi.keep_cache == 0 && fi.nonseekable == 0);
    REQUIRE(fi.fh == UINT64_C(0x0102030405060708));
    struct fuse_conn_info conn = {0};
    struct fuse_config config = {0};
    config.kernel_cache = config.auto_cache = 1;
    config.attr_timeout = config.entry_timeout = config.negative_timeout = 60;
#ifdef FUSE_CAP_WRITEBACK_CACHE
    conn.want |= FUSE_CAP_WRITEBACK_CACHE;
#endif
    cistanas_mac_private_config(&conn, &config);
    REQUIRE(config.direct_io && !config.kernel_cache && !config.auto_cache);
    REQUIRE(config.attr_timeout == 0 && config.entry_timeout == 0 && config.negative_timeout == 0);
#ifdef FUSE_CAP_WRITEBACK_CACHE
    REQUIRE(!(conn.want & FUSE_CAP_WRITEBACK_CACHE));
#endif
    struct stat st;
    REQUIRE(cistanas_mac_private_stat(&st, 0, INT64_C(0x100000025), 100, 200, 0) == 0);
    REQUIRE(S_ISREG(st.st_mode) && (st.st_mode & 0777) == 0600);
    REQUIRE(st.st_size == INT64_C(0x100000025) && st.st_birthtimespec.tv_sec == 100 && st.st_mtimespec.tv_sec == 200);
    REQUIRE(st.st_uid == geteuid() && st.st_gid == getegid());
    REQUIRE(cistanas_mac_private_stat(&st, 1, 0, 100, 200, 1) == 0);
    REQUIRE(S_ISDIR(st.st_mode) && (st.st_mode & 0777) == 0500 && st.st_nlink == 2);

    struct expected_write expected = {0};
    for (uint32_t n = 1; n <= 14; n++) {
        expected.length = n;
        expected.offset = INT64_C(1048576) - n;
        for (uint32_t i = 0; i < n; i++) expected.bytes[i] = (unsigned char)(i + n + 1);
        REQUIRE(cistanas_mac_forward_write(check_write, &expected,
            (const char *)expected.bytes, n, expected.offset, &fi) == (int)n);
    }
    REQUIRE(expected.calls == 14);
    REQUIRE(cistanas_mac_forward_write(check_write, &expected, NULL, 1, 0, &fi) == -EINVAL);
    REQUIRE(cistanas_mac_forward_write(check_write, &expected, NULL, 0, 0, &fi) == 0);
    printf("V8_MACFUSE54_HEADER_ABI_PASS OPEN STAT DIRECT_IO WRITE_1_14 NO_NATIVE_MOUNT\n");
    return 0;
}
