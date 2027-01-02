#define _GNU_SOURCE
#include "test_framework.h"
#include <errno.h>
#include <fcntl.h>
#include <stdalign.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#ifndef RENAME_EXCHANGE
#define RENAME_EXCHANGE 2u
#endif

#define REQUIRE(cond, msg)                                                     \
    do {                                                                       \
        if (!(cond)) {                                                         \
            printf("  FAIL | %s:%d | %s | errno=%d (%s)\n",                    \
                   __FILE__, __LINE__, (msg), errno, strerror(errno));         \
            __fail++;                                                          \
            goto cleanup;                                                      \
        }                                                                      \
    } while (0)

struct captured_event {
    int wd;
    uint32_t mask;
    uint32_t cookie;
    char name[64];
};

static int drain_events(int fd, struct captured_event *out, size_t max_out, size_t *out_count)
{
    size_t count = 0;
    alignas(struct inotify_event) char buf[2048];

    for (;;) {
        errno = 0;
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n == -1 && errno == EAGAIN) {
            break;
        }
        if (n < (ssize_t)sizeof(struct inotify_event)) {
            return -1;
        }
        ssize_t off = 0;
        while (off < n) {
            struct inotify_event *ev = (struct inotify_event *)(buf + off);
            if (count >= max_out) {
                errno = ENOBUFS;
                return -1;
            }
            out[count].wd = ev->wd;
            out[count].mask = ev->mask;
            out[count].cookie = ev->cookie;
            if (ev->len > 0) {
                snprintf(out[count].name, sizeof(out[count].name), "%s", ev->name);
            } else {
                out[count].name[0] = '\0';
            }
            count++;
            off += (ssize_t)sizeof(struct inotify_event) + (ssize_t)ev->len;
        }
    }
    *out_count = count;
    return 0;
}

static void test_metadata_and_truncate_events(const char *dir)
{
    char file_a[384];
    snprintf(file_a, sizeof(file_a), "%s/meta.txt", dir);

    int ffd = -1;
    int fd = -1;
    int file_a_exists = 0;

    ffd = open(file_a, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0644);
    REQUIRE(ffd >= 0, "create meta.txt");
    file_a_exists = 1;
    REQUIRE(write(ffd, "abcdef", 6) == 6, "write initial data to meta.txt");

    fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    REQUIRE(fd >= 0, "inotify_init1 for metadata/truncate test");

    int wd_dir = inotify_add_watch(fd, dir, IN_ATTRIB | IN_ACCESS | IN_MODIFY);
    REQUIRE(wd_dir >= 0, "watch dir for attrib/access/modify");
    int wd_file = inotify_add_watch(fd, file_a, IN_ATTRIB | IN_ACCESS | IN_MODIFY);
    REQUIRE(wd_file >= 0, "watch meta.txt for attrib/access/modify");

    struct captured_event evs[16];
    size_t n = 0;

    /* 1. chmod and fchmod emit IN_ATTRIB on both file and parent directory. */
    REQUIRE(chmod(file_a, 0600) == 0, "chmod meta.txt");
    REQUIRE(drain_events(fd, evs, 16, &n) == 0, "drain events after chmod meta.txt");
    int saw_dir = 0, saw_file = 0;
    for (size_t i = 0; i < n; i++) {
        if (evs[i].wd == wd_dir && evs[i].mask == IN_ATTRIB && strcmp(evs[i].name, "meta.txt") == 0) {
            saw_dir = 1;
        }
        if (evs[i].wd == wd_file && evs[i].mask == IN_ATTRIB && evs[i].name[0] == '\0') {
            saw_file = 1;
        }
    }
    REQUIRE(saw_dir && saw_file, "chmod emits IN_ATTRIB on both parent dir and file");

    REQUIRE(fchmod(ffd, 0640) == 0, "fchmod meta.txt");
    REQUIRE(drain_events(fd, evs, 16, &n) == 0, "drain events after fchmod meta.txt");
    saw_dir = 0;
    saw_file = 0;
    for (size_t i = 0; i < n; i++) {
        if (evs[i].wd == wd_dir && evs[i].mask == IN_ATTRIB && strcmp(evs[i].name, "meta.txt") == 0) {
            saw_dir = 1;
        }
        if (evs[i].wd == wd_file && evs[i].mask == IN_ATTRIB && evs[i].name[0] == '\0') {
            saw_file = 1;
        }
    }
    REQUIRE(saw_dir && saw_file, "fchmod emits IN_ATTRIB on both parent dir and file");

    /* 2. chown emits IN_ATTRIB on both file and parent directory; no-op
     *    chown(-1, -1) on a plain file emits nothing, while chown(-1, -1)
     *    clearing SUID emits IN_ATTRIB. */
    REQUIRE(chown(file_a, geteuid(), getegid()) == 0, "chown meta.txt");
    REQUIRE(drain_events(fd, evs, 16, &n) == 0, "drain events after chown meta.txt");
    saw_dir = 0;
    saw_file = 0;
    for (size_t i = 0; i < n; i++) {
        if (evs[i].wd == wd_dir && evs[i].mask == IN_ATTRIB && strcmp(evs[i].name, "meta.txt") == 0) {
            saw_dir = 1;
        }
        if (evs[i].wd == wd_file && evs[i].mask == IN_ATTRIB && evs[i].name[0] == '\0') {
            saw_file = 1;
        }
    }
    REQUIRE(saw_dir && saw_file, "chown emits IN_ATTRIB on both parent dir and file");

    REQUIRE(chown(file_a, (uid_t)-1, (gid_t)-1) == 0, "no-op chown(-1, -1) on plain file");
    REQUIRE(drain_events(fd, evs, 16, &n) == 0, "drain events after no-op chown");
    REQUIRE(n == 0, "no-op chown(-1, -1) on plain file emits no events");

    REQUIRE(chmod(file_a, 04755) == 0, "chmod 04755 meta.txt");
    REQUIRE(drain_events(fd, evs, 16, &n) == 0, "drain events after chmod 04755");
    REQUIRE(chown(file_a, (uid_t)-1, (gid_t)-1) == 0, "chown(-1, -1) clears SUID");
    REQUIRE(drain_events(fd, evs, 16, &n) == 0, "drain events after SUID-clearing chown");
    saw_dir = 0;
    saw_file = 0;
    for (size_t i = 0; i < n; i++) {
        if (evs[i].wd == wd_dir && evs[i].mask == IN_ATTRIB && strcmp(evs[i].name, "meta.txt") == 0) {
            saw_dir = 1;
        }
        if (evs[i].wd == wd_file && evs[i].mask == IN_ATTRIB && evs[i].name[0] == '\0') {
            saw_file = 1;
        }
    }
    REQUIRE(saw_dir && saw_file, "chown(-1, -1) clearing SUID emits IN_ATTRIB");
    REQUIRE(chmod(file_a, 0600) == 0, "restore mode 0600 on meta.txt");
    REQUIRE(drain_events(fd, evs, 16, &n) == 0, "drain events after restore mode 0600");

    /* 3. utimensat with both atime and mtime emits IN_ATTRIB. */
    struct timespec both_ts[2] = {
        { .tv_sec = 0, .tv_nsec = UTIME_NOW },
        { .tv_sec = 0, .tv_nsec = UTIME_NOW },
    };
    REQUIRE(utimensat(AT_FDCWD, file_a, both_ts, 0) == 0, "utimensat both times");
    REQUIRE(drain_events(fd, evs, 16, &n) == 0, "drain events after utimensat both");
    saw_dir = 0;
    saw_file = 0;
    for (size_t i = 0; i < n; i++) {
        if (evs[i].wd == wd_dir && evs[i].mask == IN_ATTRIB && strcmp(evs[i].name, "meta.txt") == 0) {
            saw_dir = 1;
        }
        if (evs[i].wd == wd_file && evs[i].mask == IN_ATTRIB && evs[i].name[0] == '\0') {
            saw_file = 1;
        }
    }
    REQUIRE(saw_dir && saw_file, "utimensat(both) emits IN_ATTRIB on both parent dir and file");

    /* 4. utimensat with atime-only emits IN_ACCESS, and mtime-only emits IN_MODIFY. */
    struct timespec atime_only[2] = {
        { .tv_sec = 0, .tv_nsec = UTIME_NOW },
        { .tv_sec = 0, .tv_nsec = UTIME_OMIT },
    };
    REQUIRE(utimensat(AT_FDCWD, file_a, atime_only, 0) == 0, "utimensat atime-only");
    REQUIRE(drain_events(fd, evs, 16, &n) == 0, "drain events after utimensat atime-only");
    saw_dir = 0;
    saw_file = 0;
    for (size_t i = 0; i < n; i++) {
        if (evs[i].wd == wd_dir && evs[i].mask == IN_ACCESS &&
            strcmp(evs[i].name, "meta.txt") == 0) {
            saw_dir = 1;
        }
        if (evs[i].wd == wd_file && evs[i].mask == IN_ACCESS &&
            evs[i].name[0] == '\0') {
            saw_file = 1;
        }
    }
    REQUIRE(saw_dir && saw_file, "utimensat(atime-only) emits IN_ACCESS on parent dir and file");

    struct timespec mtime_only[2] = {
        { .tv_sec = 0, .tv_nsec = UTIME_OMIT },
        { .tv_sec = 0, .tv_nsec = UTIME_NOW },
    };
    REQUIRE(utimensat(AT_FDCWD, file_a, mtime_only, 0) == 0, "utimensat mtime-only");
    REQUIRE(drain_events(fd, evs, 16, &n) == 0, "drain events after utimensat mtime-only");
    saw_dir = 0;
    saw_file = 0;
    for (size_t i = 0; i < n; i++) {
        if (evs[i].wd == wd_dir && evs[i].mask == IN_MODIFY &&
            strcmp(evs[i].name, "meta.txt") == 0) {
            saw_dir = 1;
        }
        if (evs[i].wd == wd_file && evs[i].mask == IN_MODIFY &&
            evs[i].name[0] == '\0') {
            saw_file = 1;
        }
    }
    REQUIRE(saw_dir && saw_file, "utimensat(mtime-only) emits IN_MODIFY on parent dir and file");

    /* 5. truncate and ftruncate emit IN_MODIFY on both file and parent directory. */
    REQUIRE(truncate(file_a, 4) == 0, "truncate meta.txt");
    REQUIRE(drain_events(fd, evs, 16, &n) == 0, "drain events after truncate");
    saw_dir = 0;
    saw_file = 0;
    for (size_t i = 0; i < n; i++) {
        if (evs[i].wd == wd_dir && evs[i].mask == IN_MODIFY && strcmp(evs[i].name, "meta.txt") == 0) {
            saw_dir = 1;
        }
        if (evs[i].wd == wd_file && evs[i].mask == IN_MODIFY && evs[i].name[0] == '\0') {
            saw_file = 1;
        }
    }
    REQUIRE(saw_dir && saw_file, "truncate emits IN_MODIFY on both parent dir and file");

    REQUIRE(ftruncate(ffd, 2) == 0, "ftruncate meta.txt");
    REQUIRE(drain_events(fd, evs, 16, &n) == 0, "drain events after ftruncate");
    saw_dir = 0;
    saw_file = 0;
    for (size_t i = 0; i < n; i++) {
        if (evs[i].wd == wd_dir && evs[i].mask == IN_MODIFY && strcmp(evs[i].name, "meta.txt") == 0) {
            saw_dir = 1;
        }
        if (evs[i].wd == wd_file && evs[i].mask == IN_MODIFY && evs[i].name[0] == '\0') {
            saw_file = 1;
        }
    }
    REQUIRE(saw_dir && saw_file, "ftruncate emits IN_MODIFY on both parent dir and file");

cleanup:
    if (fd >= 0) {
        CHECK_CLEANUP(close(fd) == 0, "close metadata/truncate inotify fd");
    }
    if (ffd >= 0) {
        CHECK_CLEANUP(close(ffd) == 0, "close meta.txt");
    }
    if (file_a_exists) {
        CHECK_CLEANUP(unlink(file_a) == 0, "unlink meta.txt");
    }
}

static void test_rename_and_exchange_events(const char *dir)
{
    char file_a[384];
    char file_b[384];
    char file_c[384];
    char sub_a[384];
    char sub_b[384];
    char nested_a[416];
    char nested_b[416];
    char dir_src[384];
    char dir_dst[384];
    char hl_a[384];
    char hl_b[384];
    char open_src[384];
    char open_dst[384];
    snprintf(file_a, sizeof(file_a), "%s/orig.txt", dir);
    snprintf(file_b, sizeof(file_b), "%s/moved.txt", dir);
    snprintf(file_c, sizeof(file_c), "%s/other.txt", dir);
    snprintf(sub_a, sizeof(sub_a), "%s/dir_a", dir);
    snprintf(sub_b, sizeof(sub_b), "%s/dir_b", dir);
    snprintf(nested_a, sizeof(nested_a), "%s/dir_a/child.txt", dir);
    snprintf(nested_b, sizeof(nested_b), "%s/dir_b/child.txt", dir);
    snprintf(dir_src, sizeof(dir_src), "%s/dir_src", dir);
    snprintf(dir_dst, sizeof(dir_dst), "%s/dir_dst", dir);
    snprintf(hl_a, sizeof(hl_a), "%s/hl_a.txt", dir);
    snprintf(hl_b, sizeof(hl_b), "%s/hl_b.txt", dir);
    snprintf(open_src, sizeof(open_src), "%s/open_src.txt", dir);
    snprintf(open_dst, sizeof(open_dst), "%s/open_dst.txt", dir);

    int ffd = -1;
    int nfd = -1;
    int fd = -1;
    int cfd = -1;
    int afd = -1;
    int hfd = -1;
    int sfd = -1;
    int ofd = -1;

    int file_a_exists = 0;
    int file_b_exists = 0;
    int file_c_exists = 0;
    int sub_a_exists = 0;
    int sub_b_exists = 0;
    int nested_a_exists = 0;
    int nested_b_exists = 0;
    int dir_src_exists = 0;
    int dir_dst_exists = 0;
    int hl_a_exists = 0;
    int hl_b_exists = 0;
    int open_src_exists = 0;
    int open_dst_exists = 0;

    ffd = open(file_a, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0644);
    REQUIRE(ffd >= 0, "create orig.txt");
    file_a_exists = 1;
    REQUIRE(close(ffd) == 0, "close orig.txt");
    ffd = -1;

    REQUIRE(mkdir(sub_a, 0755) == 0, "mkdir dir_a");
    sub_a_exists = 1;
    nfd = open(nested_a, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0644);
    REQUIRE(nfd >= 0, "create dir_a/child.txt");
    nested_a_exists = 1;
    REQUIRE(close(nfd) == 0, "close dir_a/child.txt");
    nfd = -1;

    fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    REQUIRE(fd >= 0, "inotify_init1 for rename test");

    int wd_dir = inotify_add_watch(fd, dir, IN_MOVED_FROM | IN_MOVED_TO | IN_ATTRIB | IN_MODIFY);
    REQUIRE(wd_dir >= 0, "watch dir");
    int wd_file = inotify_add_watch(fd, file_a, IN_MOVE_SELF | IN_ATTRIB | IN_MODIFY);
    REQUIRE(wd_file >= 0, "watch orig.txt");
    int wd_sub = inotify_add_watch(fd, sub_a, IN_MOVE_SELF | IN_ATTRIB);
    REQUIRE(wd_sub >= 0, "watch dir_a");
    int wd_nested = inotify_add_watch(fd, nested_a, IN_ATTRIB | IN_MODIFY);
    REQUIRE(wd_nested >= 0, "watch dir_a/child.txt");

    struct captured_event evs[32];
    size_t n = 0;

    /* 1. File rename emits IN_MOVED_FROM/IN_MOVED_TO with matching non-zero cookie and IN_MOVE_SELF. */
    REQUIRE(rename(file_a, file_b) == 0, "rename orig.txt -> moved.txt");
    file_a_exists = 0;
    file_b_exists = 1;
    REQUIRE(drain_events(fd, evs, 32, &n) == 0, "drain events after file rename");
    uint32_t from_cookie = 0;
    uint32_t to_cookie = 0;
    int saw_move_self = 0;
    for (size_t i = 0; i < n; i++) {
        if (evs[i].wd == wd_dir && evs[i].mask == IN_MOVED_FROM &&
            strcmp(evs[i].name, "orig.txt") == 0) {
            from_cookie = evs[i].cookie;
        }
        if (evs[i].wd == wd_dir && evs[i].mask == IN_MOVED_TO &&
            strcmp(evs[i].name, "moved.txt") == 0) {
            to_cookie = evs[i].cookie;
        }
        if (evs[i].wd == wd_file && evs[i].mask == IN_MOVE_SELF &&
            evs[i].cookie == 0 && evs[i].name[0] == '\0') {
            saw_move_self = 1;
        }
    }
    REQUIRE(from_cookie != 0 && from_cookie == to_cookie,
            "file rename emits matching non-zero cookie for IN_MOVED_FROM and IN_MOVED_TO");
    REQUIRE(saw_move_self, "file rename emits IN_MOVE_SELF");

    /* File watch continues receiving events via new path after rename. */
    REQUIRE(chmod(file_b, 0600) == 0, "chmod moved.txt after rename");
    REQUIRE(drain_events(fd, evs, 32, &n) == 0, "drain events after chmod moved.txt");
    int saw_file_attrib = 0;
    for (size_t i = 0; i < n; i++) {
        if (evs[i].wd == wd_file && evs[i].mask == IN_ATTRIB && evs[i].name[0] == '\0') {
            saw_file_attrib = 1;
        }
    }
    REQUIRE(saw_file_attrib, "file watch survives rename");

    /* 2. Directory rename sets IN_ISDIR on IN_MOVED_FROM/IN_MOVED_TO, not on IN_MOVE_SELF. */
    REQUIRE(rename(sub_a, sub_b) == 0, "rename dir_a -> dir_b");
    sub_a_exists = 0;
    sub_b_exists = 1;
    nested_a_exists = 0;
    nested_b_exists = 1;
    REQUIRE(drain_events(fd, evs, 32, &n) == 0, "drain events after dir rename");
    from_cookie = 0;
    to_cookie = 0;
    saw_move_self = 0;
    for (size_t i = 0; i < n; i++) {
        if (evs[i].wd == wd_dir && evs[i].mask == (IN_MOVED_FROM | IN_ISDIR) &&
            strcmp(evs[i].name, "dir_a") == 0) {
            from_cookie = evs[i].cookie;
        }
        if (evs[i].wd == wd_dir && evs[i].mask == (IN_MOVED_TO | IN_ISDIR) &&
            strcmp(evs[i].name, "dir_b") == 0) {
            to_cookie = evs[i].cookie;
        }
        if (evs[i].wd == wd_sub && evs[i].mask == IN_MOVE_SELF &&
            evs[i].cookie == 0 && evs[i].name[0] == '\0') {
            saw_move_self = 1;
        }
    }
    REQUIRE(from_cookie != 0 && from_cookie == to_cookie,
            "dir rename emits IN_ISDIR + matching non-zero cookie");
    REQUIRE(saw_move_self, "dir rename emits IN_MOVE_SELF without IN_ISDIR");

    /* Nested child file watch survives parent directory rename automatically via inode identity. */
    REQUIRE(chmod(nested_b, 0600) == 0, "chmod dir_b/child.txt after parent dir rename");
    REQUIRE(drain_events(fd, evs, 32, &n) == 0, "drain events after chmod nested_b");
    int saw_nested_attrib = 0;
    for (size_t i = 0; i < n; i++) {
        if (evs[i].wd == wd_nested && evs[i].mask == IN_ATTRIB && evs[i].name[0] == '\0') {
            saw_nested_attrib = 1;
        }
    }
    REQUIRE(saw_nested_attrib, "nested child watch survives parent dir rename");

    /* 3. Overwrite rename emits IN_ATTRIB + IN_DELETE_SELF + IN_IGNORED on replaced target. */
    cfd = open(file_c, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0644);
    REQUIRE(cfd >= 0, "create other.txt");
    file_c_exists = 1;
    REQUIRE(close(cfd) == 0, "close other.txt");
    cfd = -1;
    int wd_other = inotify_add_watch(fd, file_c, IN_ATTRIB | IN_DELETE_SELF);
    REQUIRE(wd_other >= 0, "watch other.txt");
    REQUIRE(drain_events(fd, evs, 32, &n) == 0, "drain events before overwrite rename");

    REQUIRE(rename(file_b, file_c) == 0, "overwrite rename moved.txt -> other.txt");
    file_b_exists = 0;
    file_c_exists = 1;
    REQUIRE(drain_events(fd, evs, 32, &n) == 0, "drain events after overwrite rename");
    from_cookie = 0;
    to_cookie = 0;
    int saw_replaced_attrib = 0;
    int saw_replaced_del = 0;
    int saw_replaced_ign = 0;
    for (size_t i = 0; i < n; i++) {
        if (evs[i].wd == wd_dir && evs[i].mask == IN_MOVED_FROM &&
            strcmp(evs[i].name, "moved.txt") == 0) {
            from_cookie = evs[i].cookie;
        }
        if (evs[i].wd == wd_dir && evs[i].mask == IN_MOVED_TO &&
            strcmp(evs[i].name, "other.txt") == 0) {
            to_cookie = evs[i].cookie;
        }
        if (evs[i].wd == wd_other && evs[i].mask == IN_ATTRIB) {
            saw_replaced_attrib = 1;
        }
        if (evs[i].wd == wd_other && evs[i].mask == IN_DELETE_SELF) {
            saw_replaced_del = 1;
        }
        if (evs[i].wd == wd_other && evs[i].mask == IN_IGNORED) {
            saw_replaced_ign = 1;
        }
    }
    REQUIRE(from_cookie != 0 && from_cookie == to_cookie,
            "overwrite rename emits matching cookie");
    REQUIRE(saw_replaced_attrib && saw_replaced_del && saw_replaced_ign,
            "overwrite rename emits IN_ATTRIB, IN_DELETE_SELF, and IN_IGNORED on replaced target");

    /* 4. RENAME_EXCHANGE emits paired cookies for both directions and IN_MOVE_SELF on both files. */
    afd = open(file_a, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0644);
    REQUIRE(afd >= 0, "create orig.txt for RENAME_EXCHANGE");
    file_a_exists = 1;
    REQUIRE(close(afd) == 0, "close orig.txt for RENAME_EXCHANGE");
    afd = -1;
    int wd_a2 = inotify_add_watch(fd, file_a, IN_MOVE_SELF);
    REQUIRE(wd_a2 >= 0, "watch orig.txt for RENAME_EXCHANGE");
    REQUIRE(drain_events(fd, evs, 32, &n) == 0, "drain events before RENAME_EXCHANGE");

    long ex_rc = syscall(SYS_renameat2, AT_FDCWD, file_a, AT_FDCWD, file_c, RENAME_EXCHANGE);
    REQUIRE(ex_rc == 0, "renameat2(RENAME_EXCHANGE) succeeds on ext4 workspace");
    REQUIRE(drain_events(fd, evs, 32, &n) == 0, "drain events after RENAME_EXCHANGE");
    uint32_t from_a = 0, to_c = 0, from_c = 0, to_a = 0;
    int self_a = 0, self_c = 0;
    for (size_t i = 0; i < n; i++) {
        if (evs[i].wd == wd_dir && evs[i].mask == IN_MOVED_FROM &&
            strcmp(evs[i].name, "orig.txt") == 0) {
            from_a = evs[i].cookie;
        }
        if (evs[i].wd == wd_dir && evs[i].mask == IN_MOVED_TO &&
            strcmp(evs[i].name, "other.txt") == 0) {
            to_c = evs[i].cookie;
        }
        if (evs[i].wd == wd_dir && evs[i].mask == IN_MOVED_FROM &&
            strcmp(evs[i].name, "other.txt") == 0) {
            from_c = evs[i].cookie;
        }
        if (evs[i].wd == wd_dir && evs[i].mask == IN_MOVED_TO &&
            strcmp(evs[i].name, "orig.txt") == 0) {
            to_a = evs[i].cookie;
        }
        if (evs[i].wd == wd_a2 && evs[i].mask == IN_MOVE_SELF) {
            self_a = 1;
        }
        if (evs[i].wd == wd_file && evs[i].mask == IN_MOVE_SELF) {
            self_c = 1;
        }
    }
    REQUIRE(from_a != 0 && from_a == to_c, "RENAME_EXCHANGE pairs orig->other cookie");
    REQUIRE(from_c != 0 && from_c == to_a, "RENAME_EXCHANGE pairs other->orig cookie");
    REQUIRE(from_a != from_c, "RENAME_EXCHANGE uses distinct cookies per direction");
    REQUIRE(self_a && self_c, "RENAME_EXCHANGE emits IN_MOVE_SELF on both files");

    REQUIRE(unlink(file_a) == 0, "unlink orig.txt");
    file_a_exists = 0;
    REQUIRE(unlink(file_c) == 0, "unlink other.txt");
    file_c_exists = 0;
    REQUIRE(unlink(nested_b) == 0, "unlink dir_b/child.txt");
    nested_b_exists = 0;

    /* 5. Overwriting an empty directory emits IN_ATTRIB|IN_ISDIR, IN_DELETE_SELF (no IN_ISDIR), IN_IGNORED. */
    REQUIRE(mkdir(dir_src, 0755) == 0, "mkdir dir_src for dir overwrite rename");
    dir_src_exists = 1;
    REQUIRE(mkdir(dir_dst, 0755) == 0, "mkdir dir_dst for dir overwrite rename");
    dir_dst_exists = 1;
    int wd_dst_dir = inotify_add_watch(fd, dir_dst, IN_ATTRIB | IN_DELETE_SELF);
    REQUIRE(wd_dst_dir >= 0, "watch empty dir_dst");
    REQUIRE(drain_events(fd, evs, 32, &n) == 0, "drain events before dir overwrite rename");

    REQUIRE(rename(dir_src, dir_dst) == 0, "overwrite rename dir_src -> empty dir_dst");
    dir_src_exists = 0;
    dir_dst_exists = 1;
    REQUIRE(drain_events(fd, evs, 32, &n) == 0, "drain events after dir overwrite rename");
    int dst_step = 0;
    for (size_t i = 0; i < n; i++) {
        if (evs[i].wd != wd_dst_dir) {
            continue;
        }
        REQUIRE(evs[i].name[0] == '\0', "replaced dir event has no filename");
        if (dst_step == 0) {
            REQUIRE(evs[i].mask == (IN_ATTRIB | IN_ISDIR),
                    "replaced empty dir first emits IN_ATTRIB | IN_ISDIR");
            dst_step = 1;
        } else if (dst_step == 1) {
            REQUIRE(evs[i].mask == IN_DELETE_SELF,
                    "replaced empty dir next emits IN_DELETE_SELF without IN_ISDIR");
            dst_step = 2;
        } else if (dst_step == 2) {
            REQUIRE(evs[i].mask == IN_IGNORED, "replaced empty dir finally emits IN_IGNORED");
            dst_step = 3;
        } else {
            REQUIRE(0, "unexpected extra event on replaced empty dir");
        }
    }
    REQUIRE(dst_step == 3, "replaced empty dir emitted IN_ATTRIB|IN_ISDIR -> IN_DELETE_SELF -> IN_IGNORED");

    /* 6. rmdir on a watched directory emits IN_DELETE_SELF without IN_ISDIR followed by IN_IGNORED. */
    int wd_sub_del = inotify_add_watch(fd, sub_b, IN_DELETE_SELF);
    REQUIRE(wd_sub_del >= 0, "watch dir_b for IN_DELETE_SELF");
    REQUIRE(drain_events(fd, evs, 32, &n) == 0, "drain events before rmdir dir_b");
    REQUIRE(rmdir(sub_b) == 0, "rmdir dir_b");
    sub_b_exists = 0;
    REQUIRE(drain_events(fd, evs, 32, &n) == 0, "drain events after rmdir dir_b");
    int del_step = 0;
    for (size_t i = 0; i < n; i++) {
        if (evs[i].wd != wd_sub_del) {
            continue;
        }
        if (del_step == 0) {
            REQUIRE(evs[i].mask == IN_DELETE_SELF,
                    "rmdir emits IN_DELETE_SELF without IN_ISDIR");
            del_step = 1;
        } else if (del_step == 1) {
            REQUIRE(evs[i].mask == IN_IGNORED, "rmdir emits IN_IGNORED after IN_DELETE_SELF");
            del_step = 2;
        } else {
            REQUIRE(0, "unexpected extra event on rmdir");
        }
    }
    REQUIRE(del_step == 2, "rmdir emitted IN_DELETE_SELF -> IN_IGNORED");

    /* 7. Unlinking one hardlink while another remains emits IN_ATTRIB without removing watch. */
    hfd = open(hl_a, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0644);
    REQUIRE(hfd >= 0, "create hl_a.txt");
    hl_a_exists = 1;
    REQUIRE(close(hfd) == 0, "close hl_a.txt");
    hfd = -1;
    REQUIRE(link(hl_a, hl_b) == 0, "link hl_a.txt -> hl_b.txt");
    hl_b_exists = 1;
    int wd_hl = inotify_add_watch(fd, hl_a, IN_ATTRIB | IN_DELETE_SELF);
    REQUIRE(wd_hl >= 0, "watch hl_a.txt");
    REQUIRE(drain_events(fd, evs, 32, &n) == 0, "drain events before hardlink unlink");

    REQUIRE(unlink(hl_a) == 0, "unlink first hardlink hl_a.txt");
    hl_a_exists = 0;
    REQUIRE(drain_events(fd, evs, 32, &n) == 0, "drain events after first hardlink unlink");
    int saw_hl_attrib = 0;
    for (size_t i = 0; i < n; i++) {
        if (evs[i].wd == wd_hl) {
            REQUIRE(evs[i].mask == IN_ATTRIB,
                    "non-final hardlink unlink emits IN_ATTRIB only");
            saw_hl_attrib = 1;
        }
    }
    REQUIRE(saw_hl_attrib, "non-final hardlink unlink emitted IN_ATTRIB");
    REQUIRE(unlink(hl_b) == 0, "unlink final hardlink hl_b.txt");
    hl_b_exists = 0;

    /* 8. Overwriting an open file via rename() emits IN_ATTRIB immediately while
     *    deferring IN_DELETE_SELF and IN_IGNORED until the last open fd closes. */
    sfd = open(open_src, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0644);
    REQUIRE(sfd >= 0, "create open_src.txt");
    open_src_exists = 1;
    REQUIRE(close(sfd) == 0, "close open_src.txt");
    sfd = -1;
    ofd = open(open_dst, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0644);
    REQUIRE(ofd >= 0, "create open_dst.txt");
    open_dst_exists = 1;
    int wd_open_dst = inotify_add_watch(
        fd, open_dst, IN_ATTRIB | IN_MODIFY | IN_CLOSE_WRITE | IN_DELETE_SELF);
    REQUIRE(wd_open_dst >= 0, "watch open_dst.txt");
    REQUIRE(drain_events(fd, evs, 32, &n) == 0, "drain events before open overwrite rename");

    REQUIRE(rename(open_src, open_dst) == 0, "overwrite open_dst.txt via rename");
    open_src_exists = 0;
    open_dst_exists = 1;
    REQUIRE(drain_events(fd, evs, 32, &n) == 0, "drain events after open overwrite rename");
    int saw_open_attrib = 0;
    for (size_t i = 0; i < n; i++) {
        if (evs[i].wd == wd_open_dst) {
            REQUIRE(evs[i].mask == IN_ATTRIB,
                    "rename over open file emits IN_ATTRIB without retiring watch");
            saw_open_attrib = 1;
        }
    }
    REQUIRE(saw_open_attrib, "rename over open file emitted IN_ATTRIB");

    REQUIRE(write(ofd, "still-open", 10) == 10, "write to rename-overwritten open fd");
    REQUIRE(drain_events(fd, evs, 32, &n) == 0, "drain events after write to open overwritten fd");
    int saw_open_modify = 0;
    for (size_t i = 0; i < n; i++) {
        if (evs[i].wd == wd_open_dst) {
            REQUIRE(evs[i].mask == IN_MODIFY,
                    "write to rename-overwritten open fd still emits IN_MODIFY");
            saw_open_modify = 1;
        }
    }
    REQUIRE(saw_open_modify, "write to rename-overwritten open fd emitted IN_MODIFY");

    REQUIRE(close(ofd) == 0, "close rename-overwritten open fd");
    ofd = -1;
    REQUIRE(drain_events(fd, evs, 32, &n) == 0, "drain events after closing overwritten open fd");
    int open_close_step = 0;
    for (size_t i = 0; i < n; i++) {
        if (evs[i].wd != wd_open_dst) {
            continue;
        }
        if (open_close_step == 0) {
            REQUIRE(evs[i].mask == IN_CLOSE_WRITE,
                    "closing rename-overwritten open fd first emits IN_CLOSE_WRITE");
            open_close_step = 1;
        } else if (open_close_step == 1) {
            REQUIRE(evs[i].mask == IN_DELETE_SELF,
                    "closing rename-overwritten open fd next emits IN_DELETE_SELF");
            open_close_step = 2;
        } else if (open_close_step == 2) {
            REQUIRE(evs[i].mask == IN_IGNORED,
                    "closing rename-overwritten open fd finally emits IN_IGNORED");
            open_close_step = 3;
        } else {
            REQUIRE(0, "unexpected extra event after closing rename-overwritten open fd");
        }
    }
    REQUIRE(open_close_step == 3,
            "closing rename-overwritten open fd emitted IN_CLOSE_WRITE -> IN_DELETE_SELF -> IN_IGNORED");

cleanup:
    if (ofd >= 0) {
        CHECK_CLEANUP(close(ofd) == 0, "close open_dst.txt");
    }
    if (sfd >= 0) {
        CHECK_CLEANUP(close(sfd) == 0, "close open_src.txt");
    }
    if (hfd >= 0) {
        CHECK_CLEANUP(close(hfd) == 0, "close hl_a.txt");
    }
    if (afd >= 0) {
        CHECK_CLEANUP(close(afd) == 0, "close orig.txt");
    }
    if (cfd >= 0) {
        CHECK_CLEANUP(close(cfd) == 0, "close other.txt");
    }
    if (nfd >= 0) {
        CHECK_CLEANUP(close(nfd) == 0, "close dir_a/child.txt");
    }
    if (ffd >= 0) {
        CHECK_CLEANUP(close(ffd) == 0, "close orig.txt");
    }
    if (fd >= 0) {
        CHECK_CLEANUP(close(fd) == 0, "close rename inotify fd");
    }
    if (open_dst_exists) {
        CHECK_CLEANUP(unlink(open_dst) == 0, "unlink replaced open_dst.txt");
    }
    if (open_src_exists) {
        CHECK_CLEANUP(unlink(open_src) == 0, "unlink open_src.txt");
    }
    if (hl_b_exists) {
        CHECK_CLEANUP(unlink(hl_b) == 0, "unlink hl_b.txt");
    }
    if (hl_a_exists) {
        CHECK_CLEANUP(unlink(hl_a) == 0, "unlink hl_a.txt");
    }
    if (nested_b_exists) {
        CHECK_CLEANUP(unlink(nested_b) == 0, "unlink dir_b/child.txt");
    }
    if (nested_a_exists) {
        CHECK_CLEANUP(unlink(nested_a) == 0, "unlink dir_a/child.txt");
    }
    if (file_c_exists) {
        CHECK_CLEANUP(unlink(file_c) == 0, "unlink other.txt");
    }
    if (file_b_exists) {
        CHECK_CLEANUP(unlink(file_b) == 0, "unlink moved.txt");
    }
    if (file_a_exists) {
        CHECK_CLEANUP(unlink(file_a) == 0, "unlink orig.txt");
    }
    if (dir_dst_exists) {
        CHECK_CLEANUP(rmdir(dir_dst) == 0, "rmdir dir_dst");
    }
    if (dir_src_exists) {
        CHECK_CLEANUP(rmdir(dir_src) == 0, "rmdir dir_src");
    }
    if (sub_b_exists) {
        CHECK_CLEANUP(rmdir(sub_b) == 0, "rmdir dir_b");
    }
    if (sub_a_exists) {
        CHECK_CLEANUP(rmdir(sub_a) == 0, "rmdir dir_a");
    }
}

static void test_tail_event_coalescing(const char *dir)
{
    char file_a[384];
    char file_b[384];
    snprintf(file_a, sizeof(file_a), "%s/coal_a.txt", dir);
    snprintf(file_b, sizeof(file_b), "%s/coal_b.txt", dir);

    int afd = -1;
    int bfd = -1;
    int fd_file = -1;
    int fd_dir = -1;
    int file_a_exists = 0;
    int file_b_exists = 0;

    afd = open(file_a, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0644);
    REQUIRE(afd >= 0, "create coal_a.txt");
    file_a_exists = 1;
    REQUIRE(write(afd, "abcd", 4) == 4, "write coal_a.txt");
    REQUIRE(close(afd) == 0, "close coal_a.txt");
    afd = -1;

    bfd = open(file_b, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0644);
    REQUIRE(bfd >= 0, "create coal_b.txt");
    file_b_exists = 1;
    REQUIRE(close(bfd) == 0, "close coal_b.txt");
    bfd = -1;

    struct captured_event evs[16];
    size_t n = 0;

    /* 1. Single-file IN_ATTRIB watch: two consecutive chmods without reading
     *    coalesce into one event; after draining, another chmod is readable. */
    fd_file = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    REQUIRE(fd_file >= 0, "inotify_init1 for file coalescing test");
    int wd_file = inotify_add_watch(fd_file, file_a, IN_ATTRIB | IN_MODIFY);
    REQUIRE(wd_file >= 0, "watch coal_a.txt for coalescing");

    REQUIRE(chmod(file_a, 0600) == 0, "first chmod coal_a.txt");
    REQUIRE(chmod(file_a, 0644) == 0, "second consecutive chmod coal_a.txt");
    REQUIRE(drain_events(fd_file, evs, 16, &n) == 0, "drain events after consecutive chmods");
    REQUIRE(n == 1, "consecutive identical chmod events coalesce into one");
    REQUIRE(evs[0].wd == wd_file && evs[0].mask == IN_ATTRIB && evs[0].name[0] == '\0',
            "coalesced file chmod event carries expected wd/mask/empty name");

    REQUIRE(chmod(file_a, 0640) == 0, "chmod coal_a.txt after draining queue");
    REQUIRE(drain_events(fd_file, evs, 16, &n) == 0, "drain events after post-drain chmod");
    REQUIRE(n == 1, "chmod after draining emits a fresh event");
    REQUIRE(evs[0].wd == wd_file && evs[0].mask == IN_ATTRIB && evs[0].name[0] == '\0',
            "post-drain chmod event carries expected wd/mask/empty name");

    /* 2. Intervening different mask prevents coalescing (only unread tail merges). */
    REQUIRE(chmod(file_a, 0600) == 0, "chmod before intervening truncate");
    REQUIRE(truncate(file_a, 2) == 0, "intervening truncate coal_a.txt");
    REQUIRE(chmod(file_a, 0644) == 0, "chmod after intervening truncate");
    REQUIRE(drain_events(fd_file, evs, 16, &n) == 0, "drain events after intervening truncate");
    REQUIRE(n == 3, "intervening IN_MODIFY prevents IN_ATTRIB coalescing");
    REQUIRE(evs[0].wd == wd_file && evs[0].mask == IN_ATTRIB && evs[0].name[0] == '\0',
            "first event before intervening mask is IN_ATTRIB");
    REQUIRE(evs[1].wd == wd_file && evs[1].mask == IN_MODIFY && evs[1].name[0] == '\0',
            "intervening event is IN_MODIFY");
    REQUIRE(evs[2].wd == wd_file && evs[2].mask == IN_ATTRIB && evs[2].name[0] == '\0',
            "third event after intervening mask is IN_ATTRIB");

    REQUIRE(close(fd_file) == 0, "close file coalescing inotify fd");
    fd_file = -1;

    /* 3. Directory watch: consecutive identical named events coalesce, while
     *    different names and intervening different masks do not coalesce. */
    fd_dir = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    REQUIRE(fd_dir >= 0, "inotify_init1 for dir coalescing test");
    int wd_dir = inotify_add_watch(fd_dir, dir, IN_ATTRIB | IN_MODIFY);
    REQUIRE(wd_dir >= 0, "watch dir for coalescing");

    REQUIRE(chmod(file_a, 0600) == 0, "dir watch first chmod coal_a.txt");
    REQUIRE(chmod(file_a, 0644) == 0, "dir watch second chmod coal_a.txt");
    REQUIRE(drain_events(fd_dir, evs, 16, &n) == 0, "drain dir events after consecutive chmods");
    REQUIRE(n == 1, "consecutive identical named dir events coalesce into one");
    REQUIRE(evs[0].wd == wd_dir && evs[0].mask == IN_ATTRIB &&
                strcmp(evs[0].name, "coal_a.txt") == 0,
            "coalesced dir event matches coal_a.txt");

    REQUIRE(chmod(file_a, 0600) == 0, "dir watch chmod coal_a.txt (1)");
    REQUIRE(chmod(file_b, 0600) == 0, "dir watch chmod coal_b.txt");
    REQUIRE(chmod(file_a, 0644) == 0, "dir watch chmod coal_a.txt (2)");
    REQUIRE(drain_events(fd_dir, evs, 16, &n) == 0, "drain dir events after distinct names");
    REQUIRE(n == 3, "different filenames do not coalesce and non-tail duplicates remain");
    REQUIRE(evs[0].wd == wd_dir && evs[0].mask == IN_ATTRIB &&
                strcmp(evs[0].name, "coal_a.txt") == 0,
            "first distinct-name event is coal_a.txt");
    REQUIRE(evs[1].wd == wd_dir && evs[1].mask == IN_ATTRIB &&
                strcmp(evs[1].name, "coal_b.txt") == 0,
            "second distinct-name event is coal_b.txt");
    REQUIRE(evs[2].wd == wd_dir && evs[2].mask == IN_ATTRIB &&
                strcmp(evs[2].name, "coal_a.txt") == 0,
            "third distinct-name event is coal_a.txt");

    REQUIRE(chmod(file_a, 0600) == 0, "dir watch chmod before truncate");
    REQUIRE(truncate(file_a, 1) == 0, "dir watch intervening truncate coal_a.txt");
    REQUIRE(chmod(file_a, 0644) == 0, "dir watch chmod after truncate");
    REQUIRE(drain_events(fd_dir, evs, 16, &n) == 0, "drain dir events after intervening truncate");
    REQUIRE(n == 3, "dir watch intervening IN_MODIFY prevents IN_ATTRIB coalescing");
    REQUIRE(evs[0].wd == wd_dir && evs[0].mask == IN_ATTRIB &&
                strcmp(evs[0].name, "coal_a.txt") == 0,
            "dir watch first event is IN_ATTRIB");
    REQUIRE(evs[1].wd == wd_dir && evs[1].mask == IN_MODIFY &&
                strcmp(evs[1].name, "coal_a.txt") == 0,
            "dir watch second event is IN_MODIFY");
    REQUIRE(evs[2].wd == wd_dir && evs[2].mask == IN_ATTRIB &&
                strcmp(evs[2].name, "coal_a.txt") == 0,
            "dir watch third event is IN_ATTRIB");

cleanup:
    if (fd_dir >= 0) {
        CHECK_CLEANUP(close(fd_dir) == 0, "close dir coalescing inotify fd");
    }
    if (fd_file >= 0) {
        CHECK_CLEANUP(close(fd_file) == 0, "close file coalescing inotify fd");
    }
    if (bfd >= 0) {
        CHECK_CLEANUP(close(bfd) == 0, "close coal_b.txt");
    }
    if (afd >= 0) {
        CHECK_CLEANUP(close(afd) == 0, "close coal_a.txt");
    }
    if (file_b_exists) {
        CHECK_CLEANUP(unlink(file_b) == 0, "unlink coal_b.txt");
    }
    if (file_a_exists) {
        CHECK_CLEANUP(unlink(file_a) == 0, "unlink coal_a.txt");
    }
}

static void test_excl_unlink_unlinked_open_file(const char *dir)
{
    char file_p[384];
    snprintf(file_p, sizeof(file_p), "%s/excl_unlinked.txt", dir);

    int ffd = -1;
    int ifd = -1;
    int file_p_exists = 0;

    ffd = open(file_p, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0644);
    REQUIRE(ffd >= 0, "create excl_unlinked.txt");
    file_p_exists = 1;
    REQUIRE(write(ffd, "abcd", 4) == 4, "write initial data to excl_unlinked.txt");

    ifd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    REQUIRE(ifd >= 0, "inotify_init1 for IN_EXCL_UNLINK unlinked-fd test");
    int wd = inotify_add_watch(
        ifd, file_p, IN_ATTRIB | IN_MODIFY | IN_CLOSE_WRITE | IN_EXCL_UNLINK);
    REQUIRE(wd >= 0, "watch excl_unlinked.txt with IN_EXCL_UNLINK");

    struct captured_event evs[16];
    size_t n = 0;

    /* Unlink while keeping writable fd open, then drain the link-count IN_ATTRIB. */
    REQUIRE(unlink(file_p) == 0, "unlink excl_unlinked.txt while open");
    file_p_exists = 0;
    REQUIRE(drain_events(ifd, evs, 16, &n) == 0, "drain events after unlink");
    REQUIRE(n == 1 && evs[0].wd == wd && evs[0].mask == IN_ATTRIB && evs[0].name[0] == '\0',
            "unlink emits unnamed IN_ATTRIB on open IN_EXCL_UNLINK file watch");

    /* Linux fsnotify_change() -> fsnotify_dentry() bypasses IN_EXCL_UNLINK:
     * fchmod and ftruncate on the unlinked open fd still emit unnamed events. */
    REQUIRE(fchmod(ffd, 0600) == 0, "fchmod unlinked open fd");
    REQUIRE(drain_events(ifd, evs, 16, &n) == 0, "drain events after fchmod");
    REQUIRE(n == 1 && evs[0].wd == wd && evs[0].mask == IN_ATTRIB && evs[0].name[0] == '\0',
            "fchmod on unlinked open fd emits unnamed IN_ATTRIB despite IN_EXCL_UNLINK");

    REQUIRE(ftruncate(ffd, 1) == 0, "ftruncate unlinked open fd");
    REQUIRE(drain_events(ifd, evs, 16, &n) == 0, "drain events after ftruncate");
    REQUIRE(n == 1 && evs[0].wd == wd && evs[0].mask == IN_MODIFY && evs[0].name[0] == '\0',
            "ftruncate on unlinked open fd emits unnamed IN_MODIFY despite IN_EXCL_UNLINK");

    /* File I/O write() goes through fsnotify_file() and remains filtered by IN_EXCL_UNLINK. */
    REQUIRE(write(ffd, "x", 1) == 1, "write to unlinked open fd");
    REQUIRE(drain_events(ifd, evs, 16, &n) == 0, "drain events after write");
    REQUIRE(n == 0, "write on unlinked open fd is suppressed by IN_EXCL_UNLINK");

    /* Final close suppresses IN_CLOSE_WRITE under IN_EXCL_UNLINK and emits IN_IGNORED. */
    REQUIRE(close(ffd) == 0, "close unlinked open fd");
    ffd = -1;
    REQUIRE(drain_events(ifd, evs, 16, &n) == 0, "drain events after close");
    REQUIRE(n == 1 && evs[0].wd == wd && evs[0].mask == IN_IGNORED && evs[0].name[0] == '\0',
            "closing unlinked open fd under IN_EXCL_UNLINK emits only IN_IGNORED");

cleanup:
    if (ifd >= 0) {
        CHECK_CLEANUP(close(ifd) == 0, "close IN_EXCL_UNLINK inotify fd");
    }
    if (ffd >= 0) {
        CHECK_CLEANUP(close(ffd) == 0, "close excl_unlinked.txt");
    }
    if (file_p_exists) {
        CHECK_CLEANUP(unlink(file_p) == 0, "unlink excl_unlinked.txt");
    }
}

int main(void)
{
    TEST_START("bugfix-inotify-rename-attrib-truncate");
    /* Use /var/tmp on the ext4 root filesystem (matching test-inode-timestamps
     * and test-vfs-concurrent-path-ops): STARRY_TEST_TMPDIR lives under /tmp
     * (tmpfs/ramfs), which does not implement RENAME_EXCHANGE. */
    (void)mkdir("/var/tmp", 01777);
    char dir[] = "/var/tmp/inotify-rat-XXXXXX";
    if (mkdtemp(dir) == NULL) {
        CHECK(0, "mkdtemp ext4 test dir under /var/tmp");
        TEST_DONE();
    }

    if (__fail == 0 && __cleanup_failure == 0) {
        test_metadata_and_truncate_events(dir);
    }
    if (__fail == 0 && __cleanup_failure == 0) {
        test_rename_and_exchange_events(dir);
    }
    if (__fail == 0 && __cleanup_failure == 0) {
        test_tail_event_coalescing(dir);
    }
    if (__fail == 0 && __cleanup_failure == 0) {
        test_excl_unlink_unlinked_open_file(dir);
    }

    CHECK_CLEANUP(rmdir(dir) == 0, "rmdir ext4 test dir");
    if (__fail == 0 && __cleanup_failure == 0) {
        printf("PASS: bugfix-inotify-rename-attrib-truncate\n");
    }
    TEST_DONE();
}
