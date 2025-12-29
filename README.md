# ttyPRX_SerialProxy
ttyPRX – Serial Device PTY Proxy / Hijacker

## Overview
This tool is for transparently interception an existing serial device to design custom serial filters or proxies by temporarily renaming the original device node and replacing it with a pseudo-terminal (PTY) to intercept all outgoing and incoming packets. This utility enables interposing between existing services and real serial hardware without requiring any changes to those services. It's particularly useful in environments where serial devices are accessed via fixed filesystem paths, such as embedded systems or Android.

## Intended use cases include:
- Transparent serial interception
- Protocol filtering or monitoring
- Legacy service redirection without code changes
- Embedded / Android serial virtualization

## Usage
> serialproxy {PATH_TO_SERIAL_DEV} [BAUDRATE]

Simply pass the the absolute path a given serial device (eg.: /dev/ttyHS1). When baudrate is not set, the program will use the set baudrate from given path. Once set up, the program will print the following to the shell, which then can be used with a custom reader service:
> REAL={MOVED_PATH_TO_SERIAL_DEV}
> PTY_A={PATH_TO_PTY_A}
> PTY_B={PATH_TO_PTY_B}
> BAUD={BAUDRATE}

Your new "in-between" service will need to read from the paths REAL and PTY_B.
The real serial device's file path will have been moved (eg.: /dev/ttyPRX0), however preexisting services might still hold a valid file descriptor and need to be restarted to take in the pseudo serial PTY_A.
PTY_B is the pseudo terminal that will mirror the bytes send to PTY_A by that existing service. It also serves as the filter for the existing service, as all bytes written to it will mirror back to PTY_A.
All traffic coming from the real serial device can be now intercepted, filtered and redirected to PTY_B by this your "in-between" service. Reading from PTY_A is the traffic coming from the existing service which also can be intercepted, filtered and redirected to the real serial device.


This program is intended to be run with root privileges and is designed for environments (such as Android) where serial devices are accessed via fixed filesystem paths and cannot be easily reconfigured at runtime.

## License
MIT


