cmake_minimum_required(VERSION 3.24)

project(
  omnibuf_sqlite
  VERSION 0.1.1
  DESCRIPTION "Zero-dependency loadable SQLite extension for OmniBuf v1"
  LANGUAGES CXX
)

option(OMNIBUF_SQLITE_BUILD_TESTS "Build C++ unit tests for omnibuf-sqlite" ON)
set(OMNIBUF_CPP_DIR "" CACHE PATH "Path to local omnibuf-cpp checkout (auto-detects ../omnibuf-cpp if present)")
set(SQLITE3_INCLUDE_DIR "" CACHE PATH "Directory containing sqlite3ext.h")

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Locate omnibuf-cpp headers: explicit OMNIBUF_CPP_DIR -> sibling ../omnibuf-cpp -> FetchContent v0.1.12
set(_omnibuf_cpp_resolved "")
if(OMNIBUF_CPP_DIR AND EXISTS "${OMNIBUF_CPP_DIR}/include/omnibuf/omnibuf.hpp")
  set(_omnibuf_cpp_resolved "${OMNIBUF_CPP_DIR}")
elseif(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../omnibuf-cpp/include/omnibuf/omnibuf.hpp")
  set(_omnibuf_cpp_resolved "${CMAKE_CURRENT_SOURCE_DIR}/../omnibuf-cpp")
endif()

if(_omnibuf_cpp_resolved)
  message(STATUS "Using local omnibuf-cpp headers from ${_omnibuf_cpp_resolved}")
  add_library(omnibuf_headers INTERFACE)
  target_include_directories(omnibuf_headers INTERFACE "${_omnibuf_cpp_resolved}/include")
  target_compile_features(omnibuf_headers INTERFACE cxx_std_20)
else()
  message(STATUS "Fetching omnibuf-cpp v0.1.12 via FetchContent")
  include(FetchContent)
  set(OMNIBUF_BUILD_PLUGIN OFF CACHE BOOL "" FORCE)
  set(OMNIBUF_BUILD_TESTS OFF CACHE BOOL "" FORCE)
  set(OMNIBUF_INSTALL OFF CACHE BOOL "" FORCE)
  FetchContent_Declare(
    omnibuf_cpp
    GIT_REPOSITORY https://github.com/omnibuf/omnibuf-cpp.git
    GIT_TAG        v0.1.12
    GIT_SHALLOW    TRUE
  )
  FetchContent_MakeAvailable(omnibuf_cpp)
  add_library(omnibuf_headers INTERFACE)
  target_link_libraries(omnibuf_headers INTERFACE omnibuf::omnibuf)
endif()

# Locate sqlite3ext.h without linking libsqlite3
find_path(
  _sqlite3_inc
  NAMES sqlite3ext.h
  HINTS
    "${SQLITE3_INCLUDE_DIR}"
    "$ENV{SQLITE3_INCLUDE_DIR}"
    /opt/homebrew/opt/sqlite/include
    /usr/local/opt/sqlite/include
    /usr/include
    /usr/local/include
)

if(NOT _sqlite3_inc)
  message(FATAL_ERROR "Could not find sqlite3ext.h. Install SQLite development headers or pass -DSQLITE3_INCLUDE_DIR=/path/to/include.")
endif()
message(STATUS "Found sqlite3ext.h in ${_sqlite3_inc}")

if(MSVC)
  set(OMNIBUF_SQLITE_WARN_FLAGS /W4 /wd4324)
else()
  set(OMNIBUF_SQLITE_WARN_FLAGS -Wall -Wextra -Wpedantic -Werror)
endif()

# Loadable SQLite extension module (zero libsqlite3 runtime dependency via SQLITE_EXTENSION_INIT1/2)
add_library(omnibuf_sqlite MODULE src/omnibuf_sqlite.cpp)
target_link_libraries(omnibuf_sqlite PRIVATE omnibuf_headers)
target_include_directories(omnibuf_sqlite SYSTEM PRIVATE "${_sqlite3_inc}")
target_compile_features(omnibuf_sqlite PRIVATE cxx_std_20)
target_compile_options(omnibuf_sqlite PRIVATE ${OMNIBUF_SQLITE_WARN_FLAGS})
if(NOT MSVC)
  target_compile_options(omnibuf_sqlite PRIVATE -fvisibility=hidden)
endif()

set_target_properties(
  omnibuf_sqlite
  PROPERTIES
    PREFIX ""
    OUTPUT_NAME "omnibuf"
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
)
if(APPLE)
  set_target_properties(omnibuf_sqlite PROPERTIES SUFFIX ".dylib")
endif()

if(OMNIBUF_SQLITE_BUILD_TESTS)
  enable_testing()

  add_executable(core_unit_test tests/core_unit_test.cpp)
  target_link_libraries(core_unit_test PRIVATE omnibuf_headers)
  target_include_directories(core_unit_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
  target_compile_features(core_unit_test PRIVATE cxx_std_20)
  target_compile_options(core_unit_test PRIVATE ${OMNIBUF_SQLITE_WARN_FLAGS})
  set_target_properties(
    core_unit_test
    PROPERTIES
      CXX_STANDARD 20
      CXX_STANDARD_REQUIRED ON
      CXX_EXTENSIONS OFF
  )
  add_test(NAME core_unit_test COMMAND core_unit_test)
endif()
