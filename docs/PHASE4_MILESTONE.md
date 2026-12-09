# PHASE 4 MILESTONE — MIUI Game Turbo Overlay, 3-Second Snapshot & Final Audit (COMPLETED)

> **Milestone Status:** CLOSED & VERIFIED (FINAL PROJECT STAGE)  
> **Target Device:** HTC U11+ (`msm8998` / Snapdragon 835 / Adreno 540 / `1440x2880` 18:9 / Android 9 API 28, Non-Root Userspace)  
> **Target Guest:** iOS 11.4.1 (`15G77` / `iPhone9,1` / Board `D10AP` / Apple A10 Fusion `t8010`)

---

## 1. Architecture Delivered in Phase 4

### A. 3-Second Sparse Snapshot Engine (`ios11_sandbox/snapshot.vm`)
- **Files:** `core-vm/include/d10ap_machine.h`, `core-vm/src/d10ap_machine.cpp`, `core-vm/src/jni_bridge.cpp`
- **Binary Format (`SnapshotFileHeader` — Magic `0x534E5031` `"SNP1"`, version `1`):**
  - Captures exact `1536 MiB` RAM cap metadata, `fbOffset_`, `insnCount_`, `uartLinesCount_`, elapsed uptime, `Arm64VcpuState` (`x[0..30]`, `sp`, `pc`, `nzcv`, `halted`), `AicState` (`irqPending[8]`, `irqMask[8]`), `LoadedKernelInfo`, and active 64 KiB dirty guest RAM blocks (`kSnapshotBlockSize = 65536`).
  - Tracks written pages via a lightweight **24 KiB** `dirtyBlocks_` bitmap (`markRamDirty`) plus `isBlockNonZero()` filtering, avoiding touching unallocated lazy `mmap` pages so **LMKD is never provoked** on Android 9.
  - Writes atomically to `snapshot.vm.tmp` first, then commits via `std::filesystem::rename()` to `snapshot.vm` so partial/power-cut snapshots never corrupt the existing state.
  - On `loadSnapshot()`, reads blocks into a local `stagedRam` anonymous `mmap`, atomically swaps `guestRam_` / `guestRamSize_` under `fbMutex_`, restores vCPU0 registers, AIC state, and jumps directly into SpringBoard / current VM phase in milliseconds.

### B. MIUI Game Turbo Floating Overlay, 2-Way Clipboard, Send Input & Edge Sense
- **Files:** `app/src/main/res/layout/activity_vm_display.xml`, `app/src/main/res/drawable/bg_game_turbo_glass.xml`, `bg_game_turbo_handle.xml`, `app/src/main/java/com/iosvm/u11plus/VmDisplayActivity.kt`, `SandboxExportHelper.kt`, `VmSettingsStore.kt`, `MainActivity.kt`
- **In-Activity Frosted Glass Drawer:** Implemented inside `VmDisplayActivity`'s `ConstraintLayout` with a translucent left-edge swipe handle (`gameTurboHandle`), bypassing Android 9 `SYSTEM_ALERT_WINDOW` permission blockers completely.
- **2-Way Clipboard Sync:**
  - *Android -> iOS:* Reads Android `ClipboardManager`, calls `NativeVmBridge.nativeSyncClipboardToGuest()` -> writes `ios11_sandbox/clipboard/pasteboard.txt` via Rust `sandbox_resolve_path` and asserts **AIC IRQ `44`**.
  - *iOS -> Android:* Calls `NativeVmBridge.nativeReadClipboardFromGuest()` and pushes to Android `ClipData.newPlainText`.
- **Send Input & Guest Screenshot:**
  - Dedicated buttons for **Home** (`AIC IRQ 24`), **Power/Lock**, **Volume +**, **Volume -** (`AIC IRQ 25` PMU), **Quick Text Input** (`nativeSendTextInput` -> **AIC IRQ `41`** `AppleHIDKeyboard`), and **750x1334 PNG Screenshot** (`SandboxExportHelper.saveGuestScreenshotPng` -> `ios11_sandbox/screenshots/`).
- **Floating Mini-Console & Log `.zip` Exporter:**
  - Toggleable corner overlay (`miniConsoleOverlay`) displaying live `uart_kernel` & `metal2gles` streams plus **`Xuất gói Log (.zip)`** (`SandboxExportHelper.exportLogsZip` -> `ios11_sandbox/exports/ios11_vm_logs_*.zip`).
- **HTC U11+ Edge Sense Trigger:**
  - Configurable toggle (`edgeSenseHomeEnabled` persisted in `VmSettingsStore`) intercepting `KEYCODE_ASSIST` / `KEYCODE_CAMERA` / `KEYCODE_HEADSETHOOK` in `dispatchKeyEvent()` to fire **iOS 11 Home**.

### C. Final Pre-Flight CI/CD & Code Audit
- Audited `.github/workflows/build-apk.yml`, `app/build.gradle.kts`, `core-vm/CMakeLists.txt`, `core-sandbox/Cargo.toml`, `gradle.properties`, `settings.gradle.kts`, and `tools/prepare_ipsw.py`:
  - **Zero hardcoded local paths** verified across all native, Gradle, Rust, Python, and CI configs.
  - Confirmed `SPIRV-Cross` (`vulkan-sdk-1.3.280.0`) + `ccache` + Cargo caching in `.github/workflows/build-apk.yml` (25m timeout budget safe).
  - Verified all Android XML layouts/resources parse cleanly (`AndroidManifest.xml`, `strings.xml`, `colors.xml`, `themes.xml`, drawables, layouts) and all Kotlin ViewBinding IDs align 1:1.
  - Delivered complete Vietnamese **`README.md`** covering GitHub Actions APK download, PC `prepare_ipsw.py` workflow, and HTC U11+ Sandbox deployment.

---

## 2. CRITICAL DANGERS — DO NOT VIOLATE (CAUSES INSTANT CRASH / LMKD KILL / CORRUPTION)

1. **NEVER linearly scan or `zlib`-buffer the full `1536 MiB` `guestRam_` during `saveSnapshot()`:**
   - Reading untouched anonymous `mmap` pages faults physical zero pages into Android's RSS counter, instantly pushing the app over Android 9's LMKD ceiling and killing the process. Always iterate strictly via `dirtyBlocks_` (`kSnapshotBlockSize = 65536`).
2. **NEVER unmap `guestRam_` without acquiring `fbMutex_` first:**
   - `HandlerThread("Metal2GlesRender")` reads `guestRam_ + fbOffset_` inside `copyGuestFramebuffer()` concurrently while the UI/VM thread runs `stop()` or `loadSnapshot()`. `stop()` must lock `fbMutex_` around `munmap(guestRam_, ...)`, and `loadSnapshot()` must populate a local `stagedRam` buffer completely before publishing `guestRam_` under `fbMutex_`.
3. **NEVER write directly to `snapshot.vm` in-place:**
   - Always write to `snapshot.vm.tmp` and commit with atomic `fs::rename()`. A partial write after battery drop or crash would destroy the previous bootable snapshot.
4. **NEVER replace the in-Activity Game Turbo `ConstraintLayout` overlay with `TYPE_APPLICATION_OVERLAY` unless user explicitly enables Settings:**
   - Android 9 restricts background/non-granted system alert windows; the embedded `VmDisplayActivity` overlay guarantees zero permission friction on locked HTC U11+ ROMs.

---

## 3. Project Completion Checklist (Phases 1 -> 4)
- [x] **Phase 1:** Non-Root Kotlin/MIUI14 Shell, Rust `core-sandbox` VFS & Mach-O validator, NDK Hardware Self-Test, DualLogger + Watchdog, `prepare_ipsw.py`, GitHub Actions CI.
- [x] **Phase 2:** `D10AP` ARM64 MTTCG Machine (strict `1536 MiB` RAM cap), `XNU` (`complzss` + Mach-O + `AppleArm64BootArgs`) Loader, `libslirp` (`10.0.2.15`) NAT, Live UART Watchdog.
- [x] **Phase 3:** Early Boot White Apple Logo Linear FB (`0x850000000`), `AHardwareBuffer` Zero-Copy + `SPIRV-Cross` `Metal2GLES` (`GLSL ES 3.10`), `shader_cache.bin`, SpringBoard Blur Stubbing, Dynamic VSync Toggle, 5-Pointer `TouchMapper` + 3D Touch.
- [x] **Phase 4:** MIUI Game Turbo Sidebar, 2-Way Clipboard (`IRQ 44`), Send Input (`IRQ 24/25/41`) + PNG Screenshot, Mini-Console + Log `.zip` Exporter, HTC U11+ Edge Sense Trigger, 3s Sparse `snapshot.vm`, Vietnamese `README.md`, and Full Pre-Flight CI/Code Audit.
