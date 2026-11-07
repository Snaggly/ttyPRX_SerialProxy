#include "service_watchdog.h"

#include <ctype.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <signal.h>
#include <unistd.h>

#define LOG(...) do { fprintf(stderr, "[watchdog] " __VA_ARGS__); fputc('\n', stderr); } while (0)
#define MAX_MISSING 3   /* consecutive failed checks before giving up */

static pthread_t g_thread;
static bool g_running = false;       /* thread created */
static volatile bool g_stop;
static char g_component[256];
static unsigned g_interval;

/* Component ends up in a shell command line, so be strict. */
static bool valid_component(const char *s) {
    if (!s || !*s || strlen(s) >= sizeof(g_component) || !strchr(s, '/'))
        return false;
    for (; *s; s++)
        if (!isalnum((unsigned char) *s) && !strchr("._$/", *s))
            return false;
    return true;
}

/* Runs a shell command; returns true if any output line contains `needle`. */
static bool cmd_output_contains(const char *cmd, const char *needle) {
    FILE *fp = popen(cmd, "r");
    if (!fp) return false;

    char line[1024];
    bool found = false;
    while (fgets(line, sizeof(line), fp)) {
        if (strstr(line, needle))
            found = true;           /* keep reading so the child exits cleanly */
    }
    pclose(fp);
    return found;
}


static bool service_is_running(void) {
    char cmd[512];
    /* With a component filter, dumpsys only prints matching ServiceRecords. */
    snprintf(cmd, sizeof(cmd),
             "dumpsys activity services %s 2>/dev/null", g_component);
    return cmd_output_contains(cmd, "ServiceRecord{");
}

/* Returns true if the service was started or at least found,
 * false if am reports that the component does not exist. */
static bool start_service(void) {
    char cmd[512];
    snprintf(cmd, sizeof(cmd),
             "am start-foreground-service --user 0 -n %s 2>&1", g_component);

    FILE *fp = popen(cmd, "r");
    if (!fp) {
        LOG("popen failed");
        return true;
    }   /* unknown: don't count as missing */

    char line[512];
    bool found = true;
    while (fgets(line, sizeof(line), fp)) {
        line[strcspn(line, "\r\n")] = 0;
        if (!*line) continue;
        LOG("am: %s", line);
        if (strstr(line, "Not found"))
            found = false;
    }
    pclose(fp);
    return found;
}

static void sleep_interruptible(unsigned sec) {
    for (unsigned i = 0; i < sec * 10 && !g_stop; i++) {
        struct timespec ts = {0, 100 * 1000 * 1000};  /* 100 ms */
        nanosleep(&ts, NULL);
    }
}

static void *watchdog_main(void *arg) {
    (void) arg;
    sigset_t all;
    sigfillset(&all);
    pthread_sigmask(SIG_BLOCK, &all, NULL);
    LOG("watching %s every %us", g_component, g_interval);

    unsigned missing = 0;

    while (!g_stop) {
        if (service_is_running()) {
            missing = 0;
        } else {
            LOG("%s not running, starting", g_component);
            if (start_service()) {
                missing = 0;
            } else {
                missing++;
                LOG("%s not found (%u/%d)", g_component, missing, MAX_MISSING);
                if (missing >= MAX_MISSING) {
                    LOG("service no longer exists, terminating program");
                    kill(getpid(), SIGTERM);
                    return NULL;
                }
            }
        }
        sleep_interruptible(g_interval);
    }
    return NULL;
}

int service_watchdog_start(const char *component, unsigned interval_sec) {
    if (g_running) return -1;
    if (!valid_component(component)) {
        LOG("invalid component name");
        return -1;
    }
    strcpy(g_component, component);
    g_interval = interval_sec ? interval_sec : 5;
    g_stop = false;

    if (pthread_create(&g_thread, NULL, watchdog_main, NULL) != 0) {
        LOG("pthread_create failed");
        return -1;
    }
    g_running = true;
    return 0;
}

void service_watchdog_stop(void) {
    if (!g_running) return;
    g_stop = true;
    pthread_join(g_thread, NULL);
    g_running = false;
}