cmake_minimum_required(VERSION 3.22.1)
project(core_vm LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Enable ccache automatically on GitHub Actions / local NDK builds to avoid CI timeouts
find_program(CCACHE_PROGRAM ccache)
if(CCACHE_PROGRAM)
    set(CMAKE_C_COMPILER_LAUNCHER "${CCACHE_PROGRAM}")
    set(CMAKE_CXX_COMPILER_LAUNCHER "${CCACHE_PROGRAM}")
endif()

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
    IMPORTED_SONAME "libcore_sandbox.so"
)

# Optional Khronos SPIRV-Cross static compilation (fetched & cached by CI/CD)
set(SPIRV_CROSS_DIR "${CMAKE_CURRENT_SOURCE_DIR}/third_party/SPIRV-Cross")
set(HAS_REAL_SPIRV_CROSS 0)
if(EXISTS "${SPIRV_CROSS_DIR}/CMakeLists.txt")
    set(SPIRV_CROSS_CLI OFF CACHE BOOL "" FORCE)
    set(SPIRV_CROSS_ENABLE_TESTS OFF CACHE BOOL "" FORCE)
    set(SPIRV_CROSS_ENABLE_GLSL ON CACHE BOOL "" FORCE)
    set(SPIRV_CROSS_ENABLE_HLSL OFF CACHE BOOL "" FORCE)
    set(SPIRV_CROSS_ENABLE_MSL OFF CACHE BOOL "" FORCE)
    set(SPIRV_CROSS_ENABLE_CPP OFF CACHE BOOL "" FORCE)
    set(SPIRV_CROSS_ENABLE_REFLECT OFF CACHE BOOL "" FORCE)
    set(SPIRV_CROSS_ENABLE_C_API OFF CACHE BOOL "" FORCE)
    set(SPIRV_CROSS_ENABLE_UTIL OFF CACHE BOOL "" FORCE)
    set(SPIRV_CROSS_EXCEPTIONS_TO_ASSERTIONS ON CACHE BOOL "" FORCE)
    add_subdirectory("${SPIRV_CROSS_DIR}" spirv_cross_build EXCLUDE_FROM_ALL)
    set(HAS_REAL_SPIRV_CROSS 1)
endif()

# Modular static libraries
add_library(xnu_loader STATIC
    src/xnu_loader.cpp
)
target_include_directories(xnu_loader PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)

add_library(slirp_android STATIC
    src/slirp_net.cpp
)
target_include_directories(slirp_android PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)

add_library(metal2gles STATIC
    src/apple_logo_fb.cpp
    src/metal2gles.cpp
)
target_include_directories(metal2gles PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_definitions(metal2gles PRIVATE HAS_REAL_SPIRV_CROSS=${HAS_REAL_SPIRV_CROSS})
if(HAS_REAL_SPIRV_CROSS)
    target_include_directories(metal2gles PRIVATE "${SPIRV_CROSS_DIR}")
    target_link_libraries(metal2gles spirv-cross-glsl spirv-cross-core)
endif()

add_library(d10ap_machine STATIC
    src/d10ap_machine.cpp
    src/paravirt_stubs.cpp
)
target_include_directories(d10ap_machine PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)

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
target_compile_definitions(core_vm PRIVATE HAS_REAL_SPIRV_CROSS=${HAS_REAL_SPIRV_CROSS})

find_library(LOG_LIB log REQUIRED)
find_library(ANDROID_LIB android REQUIRED)
find_library(NATIVEWINDOW_LIB nativewindow REQUIRED)
find_library(EGL_LIB EGL REQUIRED)
find_library(GLESV3_LIB GLESv3 REQUIRED)

target_link_libraries(xnu_loader ${LOG_LIB})
target_link_libraries(slirp_android ${LOG_LIB})
target_link_libraries(metal2gles ${LOG_LIB} ${NATIVEWINDOW_LIB} ${EGL_LIB} ${GLESV3_LIB})
target_link_libraries(d10ap_machine xnu_loader slirp_android metal2gles core_sandbox ${LOG_LIB})

target_link_libraries(core_vm
    d10ap_machine
    metal2gles
    xnu_loader
    slirp_android
    core_sandbox
    ${LOG_LIB}
    ${ANDROID_LIB}
    ${NATIVEWINDOW_LIB}
    ${EGL_LIB}
    ${GLESV3_LIB}
)
