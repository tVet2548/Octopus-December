# PHASE 1 MILESTONE — Foundation, Sandbox, Self-Test & CI/CD (COMPLETED)

## 1. Completed Deliverables
- `CLAUDE.md`: Master engineering constraints & non-root userspace invariants.
- `.github/workflows/build-apk.yml`: Automated Ubuntu CI cross-compiling Rust (`aarch64-linux-android`) + C++17 NDK r25b API 28 + Kotlin `app-debug.apk`.
- `core-sandbox/` (Rust `libcore_sandbox.so`):
  - `src/vfs.rs`: Userspace VFS Path Redirector forcing `/var`, `/tmp`, `/etc`, `/System`, `/Applications` strictly inside `context.getExternalFilesDir(null)/ios11_sandbox/rootfs` with canonical symlink traversal blocking.
  - `src/macho.rs`: 64-bit ARM64 Mach-O (`0xFEEDFACF`, `0x0100000C`) parser & validator.
- `core-vm/` (C++17 `libcore_vm.so`):
  - `dual_logger.cpp`: Thread-safe 256-line ring buffer writing `uart_kernel.log` and `metal2gles.log`.
  - `watchdog.cpp`: Background monitor (`15s` UART warning, `30s` Kernel Hang abort, `20s` GPU stall, `panic(cpu` Safe Mode flag).
  - `touch_mapper.cpp`: 18:9 `SurfaceView` -> `750x1334` centered viewport coordinate converter + 5-pointer multitouch + 3D Touch (`getSize() >= 0.24` or `>= 350ms`).
  - `gpu_self_test.cpp`: `AHardwareBuffer` (`750x1334 RGBA_8888`) -> `eglGetNativeClientBufferANDROID` -> `eglCreateImageKHR` -> `glEGLImageTargetTexture2DOES` + OpenGL ES 3.1 `glGetProgramBinary` shader cache check.
  - `self_test.cpp`: `1536 MiB` `mmap` probe + `/proc/meminfo` check + Adreno GPU + `libslirp` socket + Rust VFS + Watchdog + TouchMapper.
- `tools/prepare_ipsw.py`: IPSW `15G77` (`iPhone9,1` / `D10AP`) extractor, ASN.1 DER `IM4P`/`IMG4` parser, KTRR/AMFI patcher, and ~8KB ARM64 Dummy Mach-O Stub generator.
- `app/`: MIUI 14 rounded-24dp Android dashboard (`MainActivity.kt`) + 60Hz Choreographer calibration screen (`VmDisplayActivity.kt`).

## 2. Critical Invariants Established
1. **JNI Package Contract:** `com.iosvm.u11plus.NativeVmBridge` must never be renamed without updating `core-vm/src/jni_bridge.cpp`.
2. **NDK Library Link Order:** `AHardwareBuffer_*` lives in `libnativewindow.so` (`nativewindow`), NOT `android` alone.
3. **1.5 GiB RAM Ceiling:** `kVmMaxGuestRamBytes = 1536 MiB` must never be exceeded on HTC U11+ Android 9 to prevent LMKD kills.
