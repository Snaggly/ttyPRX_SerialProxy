cmake_minimum_required(VERSION 3.18)
project(serialproxy C)

add_executable(serialproxy service_watchdog.c serialproxy.c)

set_target_properties(serialproxy PROPERTIES
        C_STANDARD 11
)

# Static linking is optional but recommended
set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -static -ffunction-sections -fdata-sections -Wl,--gc-sections")
