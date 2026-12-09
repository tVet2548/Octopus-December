# CLAUDE.md — iOS 11.4.1 Userspace VM for Android 9 (HTC U11+)

## 1. Mission & Strict Constraints (Zero-Bullshit Engineering Protocol)
- **Target Device:** HTC U11+ (`msm8998` / Snapdragon 835, Adreno 540, `arm64-v8a`, Android 9 Pie / API 28, Locked Bootloader / **100% Non-Root Userspace**).
- **Target Guest OS:** iOS 11.4.1 (Build `15G77`, `iPhone9,1`, Board `D10AP`, SoC Apple A10 Fusion `t8010`).
- **Hard Resource Budgets:**
  - **Guest RAM Hard Cap:** `1536 MiB` (`1610612736` bytes) — never exceed to prevent Android 9 LMKD termination.
  - **Virtual Framebuffer:** `750x1334` (`@2x`, 16:9, `RGBA_8888`) mapped to HTC U11+ `1440x2880` (18:9) `SurfaceView` with centered `GL_LINEAR` upscaling and bottom bezel quick-action toolbar (Home button + FPS/RAM telemetry).
  - **Strict Sandbox Isolation:** All iOS 11 files, rootfs, shader cache, snapshots, and logs live strictly inside `context.getExternalFilesDir(null)/ios11_sandbox/`. Never touch `/data`, `/system`, `/dev/kvm`, or require root privileges.

## 2. Multi-Language Repository Architecture
- `app/` — Android Kotlin + XML ViewBinding app (`minSdk = 28`, `targetSdk = 34`, `arm64-v8a` only) with MIUI 14-inspired rounded 24dp card UI, Hardware Self-Test, Watchdog monitor, DualLogger, TouchMapper (5-point multitouch + 3D Touch via `getSize()` / `>350ms` LongPress), and Game Turbo floating sidebar.
- `core-vm/` — C/C++17 native engine via NDK API 28 (`CMakeLists.txt`):
  - Phase 1: `AHardwareBuffer` + EGL/OpenGL ES 3.1 zero-copy surface test, `mmap` RAM probe, userspace socket check, native `TouchMapper` & `Watchdog` ring-buffer `DualLogger`, JNI bridge (`com.iosvm.u11plus.NativeVmBridge`).
  - Phase 2+: `QEMU-iOS` (`qemu-system-aarch64` MTTCG for `D10AP`, 40-bit PA, DRAM base `0x800000000`) + `libslirp` (`10.0.2.15`).
  - Phase 3+: `Metal2GLES` (`SPIRV-Cross` Metal->GLSL ES 3.10 + `glGetProgramBinary` shader cache + SpringBoard blur stubbing).
- `core-sandbox/` — Rust (`cdylib`, `aarch64-linux-android`) compiled to `libcore_sandbox.so`:
  - Userspace VFS Path Redirector (canonical path containment + symlink escape prevention).
  - Mach-O 64-bit (`MH_MAGIC_64 = 0xFEEDFACF`, `CPU_TYPE_ARM64 = 0x0100000C`) parser & validator for Dummy Stubs.
- `tools/` — Host Python 3 scripts (`prepare_ipsw.py`):
  - Extracts `iPhone_4.7_P3_11.0_11.4.1_15G77_Restore.ipsw`, parses/decrypts IMG4 (`kernelcache`, `devicetree`, `ramdisk`), applies KTRR/AMFI bypass hooks, injects ~10KB ARM64 Dummy Mach-O Stubs (`CommCenter`, `locationd`, `biometrickitd`, `cloudd`), and generates `sandbox_manifest.json`.
- `.github/workflows/build-apk.yml` — Automated Ubuntu CI/CD compiling Rust `libcore_sandbox.so`, C++17 NDK `libcore_vm.so`, and Kotlin `app-debug.apk`.

## 3. Watchdog & Safety Thresholds (Mandatory)
- **XNU Boot Phase (0s – 45s):**
  - `> 15s` without new UART console output -> Amber Warning (`"Nhân XNU đang xử lý nặng hoặc nghẽn I/O"`).
  - `> 30s` total UART silence -> Kernel Hang (`"VM ĐÃ TREO (Kernel Hang)"`), safely terminate QEMU worker, flush `DualLogger` ring buffer, surface offending last UART line in Vietnamese.
- **SpringBoard / GPU Phase:**
  - UART active, `> 20s` without new `Metal2GLES` frame -> GPU Stall (`"Treo luồng đồ họa GPU"`), suggest shader-reduction mode on next boot.
- **Kernel Panic Detection:**
  - Matching `"panic(cpu"` in UART stream -> Persist `safe_mode_next_boot = true`, flush logs, stop VM cleanly.

## 4. Coding Discipline
1. **No Stubs / No Empty Logic:** Never leave `// TODO: implement later` in core functions. Every Phase 1 diagnostic, JNI binding, VFS path canonicalizer, Mach-O generator, and Watchdog timer must execute real logic.
2. **Memory Safety:** Explicit `munmap`, `AHardwareBuffer_release`, `eglDestroyImageKHR`, RAII wrappers in C++17, zero `unwrap()` panics across FFI boundaries in Rust (`catch_unwind` + `repr(C)` error codes).
3. **JNI Naming Contract:** Java/Kotlin class `com.iosvm.u11plus.NativeVmBridge` must match C++ `Java_com_iosvm_u11plus_NativeVmBridge_*` and Rust FFI `sandbox_*` symbols identically.
4. **First-Build Guarantee:** Phase 1 must compile cleanly on GitHub Actions (`app-debug.apk`) and run full Hardware Self-Test on HTC U11+ even before an IPSW image is copied into `ios11_sandbox/`.

## 5. Stage Milestone Docs (Mandatory Reading for Next Agent)
- `docs/PHASE1_MILESTONE.md`: Phase 1 foundation, Rust VFS, NDK Self-Test, CI/CD.
- `docs/PHASE2_MILESTONE.md`: Phase 2 `D10AP` memory/MMIO map, XNU `complzss` loader, `libslirp` NAT, **critical crash dangers**, and Phase 3/4 TODOs.
- `docs/PHASE3_MILESTONE.md`: Phase 3 Early Boot Apple Logo Linear FB, `Metal2GLES` (`SPIRV-Cross` + `shader_cache.bin`), `AHardwareBuffer` stride rules, VSync toggle, **critical crash dangers**, and Phase 4 TODOs.
- `docs/PHASE4_MILESTONE.md`: Phase 4 (FINAL) MIUI Game Turbo in-Activity overlay, 2-way Clipboard (`IRQ 44`), Send Input (`IRQ 24/25/41`), Edge Sense trigger, 3s sparse `snapshot.vm` binary spec, `fbMutex_` concurrency guards, and Pre-Flight CI audit.
- `README.md`: Step-by-step Vietnamese user & deployment guide (GitHub Actions APK build -> PC `prepare_ipsw.py` -> HTC U11+ Sandbox & Game Turbo).
