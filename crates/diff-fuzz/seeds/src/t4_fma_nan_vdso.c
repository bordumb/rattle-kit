// T4 boundary micro-benchmark: IEEE-754 NaN payload propagation & rounding modes (MXCSR).
#include <fenv.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#pragma STDC FENV_ACCESS ON

int main(void) {
    uint64_t raw = 0x7ff8000000000001ULL;
    unsigned char buf[8];
    if (read(0, buf, 8) == 8) {
        memcpy(&raw, buf, 8);
    }
    double x = 0.0;
    memcpy(&x, &raw, sizeof(x));

    fesetround(FE_DOWNWARD);
    volatile double a = x;
    volatile double b = 1.0;
    volatile double sum = a + b;
    uint64_t out_bits = 0;
    double tmp = sum;
    memcpy(&out_bits, &tmp, sizeof(out_bits));

    printf("T4 in=0x%016llx out=0x%016llx\n",
           (unsigned long long)raw, (unsigned long long)out_bits);
    return 0;
}
