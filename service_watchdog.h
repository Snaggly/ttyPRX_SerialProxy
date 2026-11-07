#ifndef SERVICE_WATCHDOG_H
#define SERVICE_WATCHDOG_H

/* Starts a background thread watching `component` ("pkg/pkg.service.Cls").
 * Returns 0 on success, -1 on error (bad name, thread failure). */
int service_watchdog_start(const char *component, unsigned interval_sec);

/* Asks the thread to stop and waits for it to exit. */
void service_watchdog_stop(void);

#endif