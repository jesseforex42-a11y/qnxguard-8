cmake_minimum_required(VERSION 3.20)
project(qnx8_motor_controller C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

add_executable(motor_resmgr_hardened
    examples/qnx8-motor-controller/motor_resmgr_hardened.c
)

if(QNX)
    target_link_libraries(motor_resmgr_hardened PRIVATE slog2 secpol)
endif()
