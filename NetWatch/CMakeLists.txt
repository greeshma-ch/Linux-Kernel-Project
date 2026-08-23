cmake_minimum_required(VERSION 3.10)
project(NetWatch LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(netwatch
    src/main.cpp
    src/PacketCapture.cpp
    src/Statistics.cpp
)

target_include_directories(netwatch PRIVATE include)
