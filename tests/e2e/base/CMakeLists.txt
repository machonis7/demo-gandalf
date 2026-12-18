cmake_minimum_required(VERSION 3.16)
project(e2e LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 17)
add_executable(e2e src/main.cpp src/legacy.cpp)
