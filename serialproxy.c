/*
 * ttyPRX – Serial Device PTY Proxy / Hijacker
 *
 * This program transparently hijacks an existing serial device by
 * temporarily renaming its device node and replacing the original
 * path with a pseudo-terminal (PTY). The goal is to interpose between
 * existing services and the real serial hardware without requiring
 * changes to those services.
 *
 * Operation overview:
 *  - Takes the path of a real serial device (e.g. /dev/ttyHS1) as input.
 *  - Ensures only one instance runs at a time via a filesystem lock.
 *  - Recovers from previous crashes by scanning /dev for renamed
 *    ttyPRX* character devices and restoring the original device node.
 *  - Renames the real serial device to the next available /dev/ttyPRX<N>.
 *  - Creates two PTYs and exposes them via:
 *        - the original device path (for legacy services)
 *        - a second /dev/ttyPRX<N> path (for auxiliary consumers)
 *  - Optionally preserves or forces the baud rate from the original
 *    serial device.
 *  - Forwards raw data bidirectionally between the two PTYs.
 *  - On termination, removes proxy-created nodes and restores the
 *    original serial device path.
 *
 * Intended use cases include:
 *   - Transparent serial interception
 *   - Protocol filtering or monitoring
 *   - Legacy service redirection without code changes
 *   - Embedded / Android serial virtualization
 *
 * This program is intended to be run with root privileges and is
 * designed for environments (such as Android) where serial devices
 * are accessed via fixed filesystem paths and cannot be easily
 * reconfigured at runtime.
 * ------------------------------------------------------------
 * MIT License
 *
 * Copyright (c) 2025 SnaggleTech
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 * ------------------------------------------------------------
 */

#include <fcntl.h>
#include <stdlib.h>
#include <stdio.h>
#include <unistd.h>
#include <string.h>
#include <termios.h>
#include <sys/select.h>
#include <errno.h>
#include <sys/stat.h>
#include <dirent.h>
#include <sys/file.h>
#include <signal.h>
#include <sys/wait.h>
#include "service_watchdog.h"

#define BUF_SIZE 4096

static char g_orig_path[64];
static char g_pty1_path[64];
static char g_pty2_path[64];

static volatile int g_real_fd = -1;
static volatile int fd_pty1;
static volatile int fd_pty2;
static volatile int lock_fd;

static volatile sig_atomic_t g_exit = 0;

/* ---------- global dynamic string array ---------- */
typedef struct {
    char **items;
    size_t len, cap;
} strvec;

static strvec g_kill_list;              /* zero-initialised = empty */

static int sv_contains(const strvec *v, const char *s) {
    for (size_t i = 0; i < v->len; i++)
        if (strcmp(v->items[i], s) == 0) return 1;
    return 0;
}

static int sv_push(strvec *v, const char *s) {
    if (v->len == v->cap) {
        size_t ncap = v->cap ? v->cap * 2 : 8;
        char **n = realloc(v->items, ncap * sizeof *n);
        if (!n) return -1;
        v->items = n;
        v->cap = ncap;
    }
    char *copy = strdup(s);
    if (!copy) return -1;
    v->items[v->len++] = copy;
    return 0;
}

static void sv_free(strvec *v) {
    for (size_t i = 0; i < v->len; i++) free(v->items[i]);
    free(v->items);
    v->items = NULL;
    v->len = v->cap = 0;
}

/* ---------- pkill wrapper (no shell) ---------- */
static int run_pkill(const char *name) {
    pid_t child = fork();
    if (child < 0) return -1;
    if (child == 0) {
        execlp("pkill", "pkill", "-9", "-x", "--", name, (char *) NULL);
        _exit(127);
    }
    int status;
    if (waitpid(child, &status, 0) < 0) return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

/* ---------- runs automatically at exit() / return from main ---------- */
static void kill_listed_processes(void) {
    for (size_t i = 0; i < g_kill_list.len; i++) {
        int rc = run_pkill(g_kill_list.items[i]);
        if (rc > 1) {
            fprintf(stderr, "pkill failed for '%s' (rc=%d)\n",
                    g_kill_list.items[i], rc);
        }
    }
}

static void recover_by_scan(const char *orig_path) {
    struct stat st;

    // If original path already exists as a character device, assume OK
    if (lstat(orig_path, &st) == 0 && S_ISCHR(st.st_mode)) {
        return;
    }

    DIR *d = opendir("/dev");
    if (!d)
        return;

    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strncmp(de->d_name, "ttyPRX", 6) != 0)
            continue;

        char path[128];
        snprintf(path, sizeof(path), "/dev/%s", de->d_name);

        // Ignore symlinks explicitly
        struct stat lst;
        if (lstat(path, &lst) < 0)
            continue;
        if (S_ISLNK(lst.st_mode))
            continue;

        // Must be a character device
        if (!S_ISCHR(lst.st_mode))
            continue;

        // Found a real serial device under ttyPRX*
        unlink(orig_path);
        rename(path, orig_path);
        printf("Restored from %s\n", path);
        break;
    }

    closedir(d);
}

static void cleanup(void) {
    // Remove PTY links
    unlink(g_orig_path);
    unlink(g_pty2_path);

    // Restore original device node
    if (access(g_pty1_path, F_OK) == 0) {
        unlink(g_orig_path);
        rename(g_pty1_path, g_orig_path);
    }

    kill_listed_processes();
    sv_free(&g_kill_list);
}

static int next_prx(char *out, size_t len) {
    for (int i = 0; i < 100; i++) {
        snprintf(out, len, "/dev/ttyPRX%d", i);
        if (access(out, F_OK) != 0)
            return 0;
    }
    return -1;
}

static speed_t get_speed(int fd) {
    struct termios t;
    if (tcgetattr(fd, &t) < 0)
        return 0;
    return cfgetispeed(&t);
}

static void set_raw(int fd, speed_t speed) {
    struct termios t;
    if (tcgetattr(fd, &t) < 0)
        return;
    cfmakeraw(&t);
    if (speed)
        cfsetispeed(&t, speed), cfsetospeed(&t, speed);
    tcsetattr(fd, TCSANOW, &t);
}

static int create_pty(char *slave, size_t len) {
    int m = posix_openpt(O_RDWR | O_NOCTTY);
    if (m < 0) return -1;
    if (grantpt(m) < 0 || unlockpt(m) < 0) {
        close(m);
        return -1;
    }
    const char *p = ptsname(m);
    if (!p) {
        close(m);
        return -1;
    }
    snprintf(slave, len, "%s", p);
    return m;
}

static int acquire_lock(void) {
    int fd = open("/dev/.ptyproxy.lock", O_CREAT | O_RDWR, 0600);
    if (fd < 0)
        return -1;

    if (flock(fd, LOCK_EX | LOCK_NB) < 0) {
        close(fd);
        return -1;
    }

    return fd;  // keep fd open for lifetime
}

static int write_status(int lock_fd, const char *real, const char *pty_a,
                        const char *pty_b, speed_t baud) {
    char buf[256];
    int len = snprintf(buf, sizeof(buf),
                       "REAL=%s\nPTY_A=%s\nPTY_B=%s\nBAUD=%d\n",
                       real, pty_a, pty_b, baud);
    if (len < 0 || (size_t) len >= sizeof(buf))
        return -1;

    if (ftruncate(lock_fd, 0) < 0)
        return -2;
    if (lseek(lock_fd, 0, SEEK_SET) < 0)
        return -3;

    write(lock_fd, buf, (size_t) len);
    return 0;
}

static void on_signal(int sig) {
    g_exit = 1;

    service_watchdog_stop();

    close(fd_pty1);
    close(fd_pty2);
    close(lock_fd);

    cleanup();
    (void) sig;
}

static void setup_signals(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal;
    sigfillset(&sa.sa_mask);
    sa.sa_flags = 0;

    int sigs[] = {SIGINT, SIGTERM, SIGQUIT, SIGHUP};
    for (size_t i = 0; i < sizeof sigs / sizeof *sigs; i++) {
        if (sigaction(sigs[i], &sa, NULL) == -1)
            perror("sigaction");
    }
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s <real_dev> [baud] [service] [k:FWReader]\n", argv[0]);
        return 1;
    }

    signal(SIGPIPE, SIG_IGN);
    const char *orig = argv[1];
    int baud = 0;
    const char *service = NULL;

    for (int i = 2; i < argc; i++) {
        if (strchr(argv[i], '/')) {
            service = argv[i];
        } else if (strncmp(argv[i], "k:", 2) == 0) {
            const char *name = argv[i] + 2;
            if (!*name) continue;

            if (strlen(name) > 15) {
                fprintf(stderr, "warning: '%s' > 15 chars; pkill -x compares "
                                "against the truncated comm name\n", name);
            }

            if (!sv_contains(&g_kill_list, name) &&
                sv_push(&g_kill_list, name) < 0)
                perror("sv_push");
        } else {
            char *end;
            long v = strtol(argv[i], &end, 10);
            if (*end != '\0' || v <= 0) {
                fprintf(stderr, "invalid baud rate: %s\n", argv[i]);
                return 1;
            }
            baud = (int) v;
        }
    }

    recover_by_scan(orig);

    lock_fd = acquire_lock();
    if (lock_fd < 0) {
        perror("locked");
        return 1;
    }

    struct stat st;
    if (stat(orig, &st) < 0) {
        perror("stat");
        return 1;
    }

    strncpy(g_orig_path, orig, sizeof(g_orig_path));

    g_real_fd = open(orig, O_RDWR | O_NOCTTY);
    if (g_real_fd < 0) {
        perror("open");
        return 1;
    }
    speed_t speed = baud ? baud : get_speed(g_real_fd);
    fchmod(g_real_fd, 0666);
    close(g_real_fd);

    if (next_prx(g_pty1_path, sizeof(g_pty1_path)) < 0) {
        fprintf(stderr, "no free ttyPRX\n");
        return 1;
    }
    if (rename(orig, g_pty1_path) < 0) {
        perror("rename");
        return 1;
    }
    if (next_prx(g_pty2_path, sizeof(g_pty2_path)) < 0) {
        fprintf(stderr, "no free ttyPRX\n");
        return 1;
    }

    char slaveA[64], slaveB[64];
    fd_pty1 = create_pty(slaveA, sizeof(slaveA));
    fd_pty2 = create_pty(slaveB, sizeof(slaveB));
    if (fd_pty1 < 0 || fd_pty2 < 0) {
        perror("pty");
        return 1;
    }

    symlink(slaveA, g_orig_path);
    symlink(slaveB, g_pty2_path);

    fchmod(fd_pty1, 0666);
    fchmod(fd_pty2, 0666);

    set_raw(fd_pty1, speed);
    set_raw(fd_pty2, speed);

    chmod(g_pty1_path, 0666);
    chmod(g_pty2_path, 0666);
    chmod(g_orig_path, 0666);

    if (write_status(lock_fd, g_pty1_path, g_pty2_path, g_orig_path, speed) < 0) {
        perror("status");
    }
    fflush(stdout);

    setup_signals();

    kill_listed_processes();

    printf("Ready\n");

    //Uncomment following block if wanting to run asynchronous
    /* pid_t pid = fork();
    if (pid == -1) {
        perror("fork");
        return 1;
    } else if (pid != 0) {
        return 0;
    } */

    if (service && service_watchdog_start(service, 5) != 0) {
        fprintf(stderr, "could not start service watchdog\n");
    }

    unsigned char buf[BUF_SIZE];
    while (!g_exit) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(fd_pty1, &rfds);
        FD_SET(fd_pty2, &rfds);

        int maxfd = (fd_pty1 > fd_pty2 ? fd_pty1 : fd_pty2) + 1;

        struct timeval tv = {.tv_sec = 1, .tv_usec = 0};
        int r = select(maxfd, &rfds, NULL, NULL, &tv);
        if (r < 0) {
            if (errno == EINTR && g_exit)
                break;
            continue;
        }

        if (FD_ISSET(fd_pty1, &rfds)) {
            ssize_t n = read(fd_pty1, buf, sizeof(buf));
            if (n > 0) write(fd_pty2, buf, n);
        }

        if (FD_ISSET(fd_pty2, &rfds)) {
            ssize_t n = read(fd_pty2, buf, sizeof(buf));
            if (n > 0) write(fd_pty1, buf, n);
        }
    }

    return 0;
}
