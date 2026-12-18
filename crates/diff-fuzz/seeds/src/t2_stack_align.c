// T2 boundary micro-benchmark: alignment, stack frames, and mmap hint near vm.mmap_min_addr.
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <unistd.h>

static uint64_t recurse_stack(uint64_t depth, uint64_t acc) {
    volatile unsigned char frame[1024];
    frame[0] = (unsigned char)(depth & 0xff);
    if (depth == 0) return acc + frame[0];
    return recurse_stack(depth - 1, acc + frame[0]);
}

int main(void) {
    unsigned char buf[16];
    ssize_t n = read(0, buf, sizeof(buf));
    uint64_t depth = (n > 0) ? (buf[0] % 64) : 16;
    uint64_t sum = recurse_stack(depth, 0);

    // Hint below vm.mmap_min_addr (4096) with MAP_FIXED must fail deterministically
    void *low = mmap((void *)0x100, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    int low_err = (low == MAP_FAILED) ? errno : 0;
    if (low != MAP_FAILED) munmap(low, 4096);

    printf("T2 depth=%llu sum=%llu low_err=%d\n",
           (unsigned long long)depth, (unsigned long long)sum, low_err);
    return 0;
}
