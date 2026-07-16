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

#define BUF_SIZE 4096

static char g_orig_path[64];
static char g_pty1_path[64];
static char g_pty2_path[64];
static dev_t g_rdev;
static mode_t g_mode;
static int g_real_fd = -1;

static volatile sig_atomic_t g_exit = 0;

static void on_signal(int sig) {
    (void) sig;
    g_exit = 1;
}

static void setup_signals(void) {
    struct sigaction sa;
    sa.sa_handler = on_signal;
    sigfillset(&sa.sa_mask);

    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGQUIT, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);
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

int main(int argc, char **argv) {
    if (argc != 2 && argc != 3) {
        fprintf(stderr, "usage: %s <real_dev> [baud]\n", argv[0]);
        return 1;
    }
    signal(SIGPIPE, SIG_IGN);
    const char *orig = argv[1];
    int force_baud = (argc == 3);
    int baud = force_baud ? atoi(argv[2]) : 0;

    recover_by_scan(orig);

    int lock_fd = acquire_lock();
    if (lock_fd < 0) {
        perror("locked");
        return 1;
    }

    struct stat st;
    if (stat(orig, &st) < 0) {
        perror("stat");
        return 1;
    }

    g_rdev = st.st_rdev;
    g_mode = st.st_mode;
    strncpy(g_orig_path, orig, sizeof(g_orig_path));

    g_real_fd = open(orig, O_RDWR | O_NOCTTY);
    if (g_real_fd < 0) {
        perror("open");
        return 1;
    }
    speed_t speed = force_baud ? baud : get_speed(g_real_fd);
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
    int fd_pty1 = create_pty(slaveA, sizeof(slaveA));
    int fd_pty2 = create_pty(slaveB, sizeof(slaveB));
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

    printf("REAL=%s\nPTY_A=%s\nPTY_B=%s\nBAUD=%d\n",
           g_pty1_path, g_pty2_path, g_orig_path, speed);
    fflush(stdout);

    setup_signals();

    //Uncomment following block if wanting to run asynchronously
    /*pid_t pid = fork();
    if (pid == -1) {
        perror("fork");
        return 1;
    } else if (pid != 0) {
        return 0;
    }*/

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

    close(fd_pty1);
    close(fd_pty2);
    close(lock_fd);
    cleanup();
    return 0;
}
