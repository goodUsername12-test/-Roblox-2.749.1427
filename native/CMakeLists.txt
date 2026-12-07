cmake_minimum_required(VERSION 3.22.1)
project(ephs_roblox LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(ephs SHARED
    src/main.cpp
)

target_include_directories(ephs PRIVATE include)
target_link_libraries(ephs PRIVATE log)
