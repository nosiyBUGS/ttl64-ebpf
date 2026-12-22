#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef SYS_bpf
#define SYS_bpf 280
#endif

#define BPF_PROG_LOAD 5
#define BPF_OBJ_PIN 6
#define BPF_PROG_TYPE_SCHED_CLS 3

struct bpf_insn {
    uint8_t code;
    uint8_t regs;
    int16_t off;
    int32_t imm;
};

/* tc egress classifier for raw-IP cellular interfaces:
 *   IPv4 -> TTL = 64 (offset 8)
 *   IPv6 -> Hop Limit = 64 (offset 7)
 * Returns TC_ACT_OK.
 */
static struct bpf_insn prog[] = {
    {0xbf, 0x16, 0, 0},
    {0x72, 0x0a, -1, 0},
    {0xbf, 0x61, 0, 0},
    {0xb7, 0x02, 0, 0},
    {0xbf, 0xa3, 0, 0},
    {0x07, 0x03, 0, -1},
    {0xb7, 0x04, 0, 1},
    {0xb7, 0x05, 0, 0},
    {0x85, 0x00, 0, 26},
    {0x71, 0xa7, -1, 0},
    {0x77, 0x07, 0, 4},
    {0x72, 0x0a, -1, 64},
    {0x15, 0x07, 2, 4},
    {0x15, 0x07, 29, 6},
    {0x05, 0x00, 45, 0},
    {0x6a, 0x0a, -2, 0},
    {0xbf, 0x61, 0, 0},
    {0xb7, 0x02, 0, 8},
    {0xbf, 0xa3, 0, 0},
    {0x07, 0x03, 0, -2},
    {0xb7, 0x04, 0, 2},
    {0xb7, 0x05, 0, 0},
    {0x85, 0x00, 0, 26},
    {0x69, 0xa7, -2, 0},
    {0xbf, 0x78, 0, 0},
    {0x57, 0x08, 0, 65280},
    {0x47, 0x08, 0, 64},
    {0x1d, 0x87, 32, 0},
    {0x72, 0x0a, -1, 64},
    {0xbf, 0x61, 0, 0},
    {0xb7, 0x02, 0, 8},
    {0xbf, 0xa3, 0, 0},
    {0x07, 0x03, 0, -1},
    {0xb7, 0x04, 0, 1},
    {0xb7, 0x05, 0, 0},
    {0x85, 0x00, 0, 9},
    {0xbf, 0x61, 0, 0},
    {0xb7, 0x02, 0, 10},
    {0xbf, 0x73, 0, 0},
    {0xbf, 0x84, 0, 0},
    {0xb7, 0x05, 0, 2},
    {0x85, 0x00, 0, 10},
    {0x05, 0x00, 17, 0},
    {0x6a, 0x0a, -2, 0},
    {0xbf, 0x61, 0, 0},
    {0xb7, 0x02, 0, 7},
    {0xbf, 0xa3, 0, 0},
    {0x07, 0x03, 0, -2},
    {0xb7, 0x04, 0, 1},
    {0xb7, 0x05, 0, 0},
    {0x85, 0x00, 0, 26},
    {0x71, 0xa7, -2, 0},
    {0x15, 0x07, 7, 64},
    {0xbf, 0x61, 0, 0},
    {0xb7, 0x02, 0, 7},
    {0xbf, 0xa3, 0, 0},
    {0x07, 0x03, 0, -1},
    {0xb7, 0x04, 0, 1},
    {0xb7, 0x05, 0, 0},
    {0x85, 0x00, 0, 9},
    {0xb7, 0x00, 0, 0},
    {0x95, 0x00, 0, 0},
};

static const char license[] = "GPL";

static int bpf_sys(int cmd, void *attr, unsigned int size)
{
    return (int)syscall(SYS_bpf, cmd, attr, size);
}

int main(int argc, char **argv)
{
    const char *pinpath = argc > 1 ? argv[1] : "/sys/fs/bpf/ttl64";
    uint8_t attr[128];
    static char logbuf[65536];
    struct rlimit rl;

    /* BPF program/map accounting uses RLIMIT_MEMLOCK on this kernel. */
    rl.rlim_cur = RLIM_INFINITY;
    rl.rlim_max = RLIM_INFINITY;
    if (setrlimit(RLIMIT_MEMLOCK, &rl) != 0) {
        fprintf(stderr, "setrlimit(RLIMIT_MEMLOCK) failed: errno=%d (%s)\n", errno, strerror(errno));
        return 3;
    }

    memset(attr, 0, sizeof(attr));
    memset(logbuf, 0, sizeof(logbuf));

    /* BPF_PROG_LOAD */
    *(uint32_t *)(attr + 0) = BPF_PROG_TYPE_SCHED_CLS;
    *(uint32_t *)(attr + 4) = (uint32_t)(sizeof(prog) / sizeof(prog[0]));
    *(uint64_t *)(attr + 8) = (uint64_t)(uintptr_t)prog;
    *(uint64_t *)(attr + 16) = (uint64_t)(uintptr_t)license;
    *(uint32_t *)(attr + 24) = 1; /* log_level */
    *(uint32_t *)(attr + 28) = (uint32_t)sizeof(logbuf);
    *(uint64_t *)(attr + 32) = (uint64_t)(uintptr_t)logbuf;
    memcpy(attr + 48, "ttl64", 6);

    int fd = bpf_sys(BPF_PROG_LOAD, attr, sizeof(attr));
    if (fd < 0) {
        fprintf(stderr, "BPF_PROG_LOAD failed: errno=%d (%s)\n", errno, strerror(errno));
        if (logbuf[0]) {
            fprintf(stderr, "verifier log:\n%s\n", logbuf);
        }
        return 1;
    }
    printf("BPF_PROG_LOAD ok fd=%d\n", fd);

    /* BPF_OBJ_PIN */
    memset(attr, 0, sizeof(attr));
    *(uint64_t *)(attr + 0) = (uint64_t)(uintptr_t)pinpath;
    *(uint32_t *)(attr + 8) = (uint32_t)fd;
    *(uint32_t *)(attr + 12) = 0;

    int r = bpf_sys(BPF_OBJ_PIN, attr, 24);
    if (r < 0) {
        fprintf(stderr, "BPF_OBJ_PIN failed: errno=%d (%s) path=%s\n", errno, strerror(errno), pinpath);
        return 2;
    }
    printf("BPF_OBJ_PIN ok path=%s\n", pinpath);
    return 0;
}
