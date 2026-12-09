cmake_minimum_required(VERSION 3.22.1)
project(core_vm LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_compile_options(
    -Wall
    -Wextra
    -Werror=return-type
    -fvisibility=hidden
    -D__ANDROID_API__=28
)

set(SANDBOX_SO_PATH "${CMAKE_CURRENT_SOURCE_DIR}/../app/src/main/jniLibs/${ANDROID_ABI}/libcore_sandbox.so")

add_library(core_sandbox SHARED IMPORTED)
set_target_properties(core_sandbox PROPERTIES
    IMPORTED_LOCATION "${SANDBOX_SO_PATH}"
)

add_library(core_vm SHARED
    src/dual_logger.cpp
    src/watchdog.cpp
    src/touch_mapper.cpp
    src/gpu_self_test.cpp
    src/self_test.cpp
    src/jni_bridge.cpp
)

target_include_directories(core_vm PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

find_library(LOG_LIB log REQUIRED)
find_library(ANDROID_LIB android REQUIRED)
find_library(NATIVEWINDOW_LIB nativewindow REQUIRED)
find_library(EGL_LIB EGL REQUIRED)
find_library(GLESV3_LIB GLESv3 REQUIRED)

target_link_libraries(core_vm
    core_sandbox
    ${LOG_LIB}
    ${ANDROID_LIB}
    ${NATIVEWINDOW_LIB}
    ${EGL_LIB}
    ${GLESV3_LIB}
)
