// T3 boundary micro-benchmark: SIGPIPE masking & self-signal delivery with rt_sigprocmask/rt_sigaction.
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <unistd.h>

static volatile sig_atomic_t seen_usr1 = 0;

static void on_usr1(int sig) {
    (void)sig;
    seen_usr1 += 1;
}

int main(void) {
    struct sigaction sa = {0};
    sa.sa_handler = on_usr1;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART;
    int r_act = sigaction(SIGUSR1, &sa, NULL);

    // Block SIGUSR1, raise it, then unblock and confirm single delivery
    sigset_t set, old;
    sigemptyset(&set);
    sigaddset(&set, SIGUSR1);
    sigprocmask(SIG_BLOCK, &set, &old);
    raise(SIGUSR1);
    int before = seen_usr1;
    sigprocmask(SIG_SETMASK, &old, NULL);
    int after = seen_usr1;

    // Ignore SIGPIPE and write to closed pipe -> EPIPE
    signal(SIGPIPE, SIG_IGN);
    int fds[2];
    int pipe_err = 0;
    if (pipe(fds) == 0) {
        close(fds[0]);
        ssize_t w = write(fds[1], "x", 1);
        pipe_err = (w < 0) ? errno : 0;
        close(fds[1]);
    }

    printf("T3 act=%d before=%d after=%d pipe_err=%d\n", r_act, before, after, pipe_err);
    return 0;
}
