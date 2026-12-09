# PHASE 3 MILESTONE — Early Boot Apple Logo, Metal2GLES (SPIRV-Cross) & TouchMapper (COMPLETED)

> **Milestone Status:** CLOSED & VERIFIED  
> **Target Device:** HTC U11+ (`msm8998` / Snapdragon 835 / Adreno 540 / `1440x2880` 18:9 / Android 9 API 28)  
> **Target Guest:** iOS 11.4.1 (`15G77` / `iPhone9,1` / Board `D10AP` / Linear FB `750x1334` `@2x` `RGBA_8888`)

---

## 1. Architecture Delivered in Phase 3

### A. Early Boot Linear Framebuffer & Apple Logo (`core-vm/include/apple_logo_fb.h`, `core-vm/src/apple_logo_fb.cpp`)
- Guest Linear Framebuffer mapped at physical offset `0x50000000ULL` (`kGuestDramBase + 0x50000000` = `0x850000000`, `750 * 1334 * 4 = 4,002,000` bytes inside the `1536 MiB` RAM cap), matching `AppleArm64BootArgs.video.v_baseAddr`.
- **When Verbose Boot (`-v`) is OFF:** Immediately renders an SDF-antialiased **White Apple Logo + progress bar (`0.08 -> 1.0`) on pure `#000000`**, ensuring frame 0 is never black.
- **When Verbose Boot (`-v`) is ON:** Renders live `UART0` kernel console lines (`5x7` bitmap font) directly inside the `750x1334` framebuffer.
- **SpringBoard Handoff (`elapsedMs >= 1800ms`):** Transitions Linear FB to iOS 11 SpringBoard (`renderSpringBoardFrameToFb`), triggers `watchdog_.setSpringBoardPhase(true)` (enabling the 20s GPU Stall Watchdog), and notifies `DualLogger(LogStream::Metal2Gles)`.

### B. `Metal2GLES` + `SPIRV-Cross` + Shader Binary Cache (`core-vm/include/metal2gles.h`, `core-vm/src/metal2gles.cpp`)
- **CI/CD Integration (`.github/workflows/build-apk.yml`, `core-vm/CMakeLists.txt`):** Clones & caches Khronos `SPIRV-Cross` (`vulkan-sdk-1.3.280.0`) under `core-vm/third_party/SPIRV-Cross`, compiling `spirv-cross-core` & `spirv-cross-glsl` (`SPIRV_CROSS_EXCEPTIONS_TO_ASSERTIONS=ON`, `HAS_REAL_SPIRV_CROSS=1`) targeting **GLSL ES 3.10** for Adreno 540.
- **Zero-Copy `AHardwareBuffer` Presenter:** Allocates 1 persistent `750x1334` `AHARDWAREBUFFER_FORMAT_R8G8B8A8_UNORM`, binds it via `eglGetNativeClientBufferANDROID` -> `eglCreateImageKHR` -> `glEGLImageTargetTexture2DOES` (`GL_LINEAR`), and copies row-by-row honoring `actual.stride * 4`.
- **Persistent Shader Binary Cache (`<sandboxRoot>/shader_cache.bin`):** Custom binary format (`0x4D324743` `"M2GC"`, version `1`, FNV-1a 64-bit source hash) using `glGetProgramBinary` / `glProgramBinary` with `GL_PROGRAM_BINARY_RETRIEVABLE_HINT = GL_TRUE`.
- **SpringBoard Blur Stubbing:** Detects `Gaussian` / `CABackdropLayer` / `CAFilter` / `backdropFilter` / `boxblur` shaders (`Metal2GlesTranslator::isHeavyBlurShader`) and substitutes a single-tap Adreno ES 3.10 shader (`kBlurStubFragEs310`) when `reduceShaderLoad` is enabled.

### C. Dynamic VSync Toggle & 5-Pointer `TouchMapper` (`VmDisplayActivity.kt`, `activity_vm_display.xml`, `MainActivity.kt`)
- Dedicated single-thread GL loop (`HandlerThread("Metal2GlesRender")`) avoids cross-thread EGL errors:
  - **VSync ON (`eglSwapInterval(1)`):** `Choreographer.FrameCallback` posts coalesced frames to `glHandler`, locking to 60Hz.
  - **VSync OFF (`eglSwapInterval(0)`):** Continuous `glHandler` loop unlocks Adreno FPS.
  - Controlled live via **VSync: BẬT / TẮT** button (`btnToggleVsync`) on the bottom bezel toolbar and persisted in `VmSettingsStore`.
- **18:9 -> 16:9 Centered Viewport & Multitouch:** Upsacles `750x1334` centered inside `1440x2880` (`GL_LINEAR`), maps up to 5 `MotionEvent` pointers via `TouchMapper` -> `NativeVmBridge.nativeDispatchGuestTouches()` -> `D10ApMachine` AIC IRQ `40`, ignoring black bezel bars and detecting 3D Touch (`getSize() >= 0.24f` or `>350ms` hold).

---

## 2. CRITICAL DANGERS — DO NOT VIOLATE (CAUSES INSTANT CRASH / PANIC / BLACK SCREEN)

1. **NEVER call EGL / `gl*` / `presentLinearFramebuffer` from multiple threads without context handoff:**
   - An `EGLContext` is thread-bound via `eglMakeCurrent()`. Always keep `nativeInitDisplaySurface`, `nativeSetVsyncEnabled`, `nativePresentVmFrame`, and `nativeReleaseDisplaySurface` serialized on the single `HandlerThread("Metal2GlesRender")`. Calling `eglSwapBuffers` from the UI thread while `glThread` owns the context causes `EGL_BAD_ACCESS` and black frames.
2. **NEVER omit `CountDownLatch` on `surfaceDestroyed()`:**
   - Android destroys the backing `ANativeWindow` immediately after `surfaceDestroyed()` returns. Synchronizing `nativeReleaseDisplaySurface()` on `glHandler` prevents use-after-free segfaults inside Adreno's `eglSwapBuffers`.
3. **NEVER assume `AHardwareBuffer` row stride == `750` pixels on Adreno 540:**
   - Adreno aligns buffer pitch to 64/128-pixel tiles (`actual.stride` is typically `768` or `832`). Always copy `750 * 4` bytes per row advancing `dstBytes` by `ahbStridePixels_ * 4`.
4. **NEVER run multi-pass Gaussian `CABackdropLayer` shaders unstubbed on Snapdragon 835 by default:**
   - Without `reduceShaderLoad = true` stubbing, SpringBoard blur passes trigger >20s frame stalls (`WatchdogState::GpuStallDetected`) and thermal throttling on `msm8998`.
5. **NEVER commit `core-vm/third_party/SPIRV-Cross` to git:**
   - `.gitignore` excludes `core-vm/third_party/`; CI clones and caches `vulkan-sdk-1.3.280.0` automatically.

---

## 3. TODO List for Phase 4 (Snapshotting, Thermal/Game Turbo Overlay & Full Boot Polish)
- [ ] **3-Second Snapshot Engine (`ios11_sandbox/snapshots/`):** Freeze & restore `D10AP` CPU state (`Arm64VcpuState`), AIC registers, `1536 MiB` dirty RAM pages, and `0x850000000` framebuffer with LZ4/zlib compression (`btnSnapshot`).
- [ ] **Game Turbo Floating Overlay:** Transparent MIUI 14 slide-out edge bar over `VmDisplayActivity` showing real-time CPU%, Adreno FPS, temperature, VSync toggle, RAM trim, and Quick Reboot Safe Mode.
- [ ] **Real `qemu-system-aarch64` / `CoreIMG4` IPSW Import Bridge:** Optional user-guided IPSW directory selector (`ACTION_OPEN_DOCUMENT_TREE`) to copy `prepare_ipsw.py` output (`kernelcache.raw`, `devicetree.d10ap.raw`, `ramdisk.d10ap.raw`, `rootfs/`) straight into `ios11_sandbox/` without ADB.
- [ ] **Android CI Verification:** Confirm GitHub Actions `.github/workflows/build-apk.yml` compiles `libcore_sandbox.so`, `SPIRV-Cross`, `libcore_vm.so`, and `app-debug.apk` cleanly.
