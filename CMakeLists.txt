cmake_minimum_required(VERSION 3.15)
project(libsmb2_python LANGUAGES C CXX)

# libsmb2 is built as a static library and linked into the Python module,
# so the wheel needs no separate libsmb2.so. It must be position independent.
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(BUILD_SHARED_LIBS     OFF CACHE BOOL "" FORCE)
set(ENABLE_EXAMPLES       OFF CACHE BOOL "" FORCE)
set(ENABLE_UTILS          OFF CACHE BOOL "" FORCE)
set(ENABLE_LIBDCERPC      OFF CACHE BOOL "" FORCE)
set(ENABLE_LIBQUIC        OFF CACHE BOOL "" FORCE)
set(ENABLE_RDMA           OFF CACHE BOOL "" FORCE)
set(ENABLE_LIBKRB5        OFF CACHE BOOL "" FORCE)
set(ENABLE_GSSAPI         OFF CACHE BOOL "" FORCE)
add_subdirectory(third_party/libsmb2 EXCLUDE_FROM_ALL)

add_subdirectory(third_party/pybind11)
pybind11_add_module(_libsmb2 src/_libsmb2.cpp)
target_link_libraries(_libsmb2 PRIVATE smb2)
target_include_directories(_libsmb2 PRIVATE third_party/libsmb2/include)

install(TARGETS _libsmb2 DESTINATION libsmb2)
