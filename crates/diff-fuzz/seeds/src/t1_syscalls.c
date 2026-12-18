// T1 boundary micro-benchmark: syscalls & error paths (mmap/mremap/madvise/openat/short-read).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

int main(void) {
    unsigned char buf[128];
    ssize_t n = read(0, buf, sizeof(buf));
    if (n < 0) n = 0;

    // Probe mmap -> madvise(MADV_DONTNEED) -> mremap(MREMAP_MAYMOVE) -> munmap
    void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    int r_madv = -1, r_mremap = -1, r_open = -1;
    if (p != MAP_FAILED) {
        ((unsigned char *)p)[0] = (n > 0) ? buf[0] : 0x5a;
        r_madv = madvise(p, 4096, MADV_DONTNEED);
        void *q = mremap(p, 4096, 8192, MREMAP_MAYMOVE);
        if (q != MAP_FAILED) {
            r_mremap = ((unsigned char *)q)[0]; // must be zero after MADV_DONTNEED
            munmap(q, 8192);
        } else {
            r_mremap = -errno;
            munmap(p, 4096);
        }
    }
    int fd = openat(AT_FDCWD, "definitely_missing_boundary_file_t1", O_RDONLY);
    r_open = (fd < 0) ? -errno : fd;
    if (fd >= 0) close(fd);

    printf("T1 n=%zd madv=%d mremap_byte=%d open=%d\n", n, r_madv, r_mremap, r_open);
    return 0;
}
