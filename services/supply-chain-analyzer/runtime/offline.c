#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/landlock.h>
#include <seccomp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef LANDLOCK_ACCESS_FS_TRUNCATE
#define LANDLOCK_ACCESS_FS_TRUNCATE (1ULL << 14)
#endif

static void fail(const char *stage) {
    fprintf(stderr, "scanner_offline_%s_failed\n", stage);
    exit(125);
}

static void allow_path(int rules, const char *path, uint64_t access) {
    int fd = open(path, O_PATH | O_CLOEXEC);
    struct landlock_path_beneath_attr rule = {.parent_fd = fd, .allowed_access = access};
    if (fd < 0 || syscall(SYS_landlock_add_rule, rules, LANDLOCK_RULE_PATH_BENEATH, &rule, 0))
        fail("path");
    close(fd);
}

static void restrict_files(const char *scratch, const char *db, const char *config, const char *binary) {
    if (syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION) < 3)
        fail("landlock");
    const uint64_t read = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
    struct landlock_ruleset_attr attr = {
        .handled_access_fs = (LANDLOCK_ACCESS_FS_TRUNCATE << 1) - 1
    };
    int rules = syscall(SYS_landlock_create_ruleset, &attr, sizeof(attr), 0);
    if (rules < 0)
        fail("landlock");
    allow_path(rules, ".", read);
    allow_path(rules, db, read);
    allow_path(rules, config, LANDLOCK_ACCESS_FS_READ_FILE);
    allow_path(rules, binary, LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_EXECUTE);
    allow_path(rules, scratch, read | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_TRUNCATE |
               LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_MAKE_DIR |
               LANDLOCK_ACCESS_FS_REMOVE_FILE | LANDLOCK_ACCESS_FS_REMOVE_DIR |
               LANDLOCK_ACCESS_FS_REFER);
    if (syscall(SYS_landlock_restrict_self, rules, 0))
        fail("landlock");
    close(rules);
}

static void restrict_network(void) {
    const int denied[] = {
        SCMP_SYS(socket), SCMP_SYS(socketpair), SCMP_SYS(connect),
        SCMP_SYS(io_uring_setup), SCMP_SYS(io_uring_enter), SCMP_SYS(io_uring_register),
        SCMP_SYS(pidfd_getfd), SCMP_SYS(ptrace), SCMP_SYS(process_vm_readv),
        SCMP_SYS(process_vm_writev)
    };
    scmp_filter_ctx filter = seccomp_init(SCMP_ACT_ALLOW);
    if (!filter)
        fail("seccomp");
    for (size_t i = 0; i < sizeof(denied) / sizeof(denied[0]); i++) {
        if (seccomp_rule_add(filter, SCMP_ACT_ERRNO(EPERM), denied[i], 0) < 0)
            fail("seccomp");
    }
    if (seccomp_load(filter) < 0)
        fail("seccomp");
    seccomp_release(filter);
}

int main(int argc, char **argv) {
    /* scratch, DB, config, forbidden readable file, file-size limit, executable, args */
    if (argc < 8)
        fail("arguments");
    for (int i = 1; i <= 6; i++)
        if (i != 5 && argv[i][0] != '/')
            fail("arguments");
    char *end;
    errno = 0;
    unsigned long long bytes = strtoull(argv[5], &end, 10);
    if (errno || *end || !bytes || bytes > INT64_MAX)
        fail("limit");
    struct rlimit limit = {bytes, bytes};
    int before = open(argv[4], O_RDONLY | O_CLOEXEC);
    if (before < 0 || close(before) || setrlimit(RLIMIT_FSIZE, &limit))
        fail("setup");
    if (prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) || close_range(3, UINT_MAX, 0))
        fail("setup");
    restrict_network();
    restrict_files(argv[1], argv[2], argv[3], argv[6]);
    if (socket(AF_INET, SOCK_STREAM, 0) != -1 || errno != EPERM)
        fail("network_probe");
    if (open(argv[4], O_RDONLY) != -1 || errno != EACCES)
        fail("read_probe");
    execv(argv[6], argv + 6);
    fail("exec");
}
