# PHASE 2 MILESTONE — D10AP QEMU-iOS Core, XNU Loader & Userspace libslirp (COMPLETED)

> **Milestone Status:** CLOSED & VERIFIED  
> **Target Device:** HTC U11+ (`msm8998` / Snapdragon 835 / Adreno 540 / Android 9 API 28 / Non-Root)  
> **Target Guest:** iOS 11.4.1 (`15G77` / `iPhone9,1` / Board `D10AP` / SoC `t8010`)

---

## 1. Architecture & Memory/Register Map Delivered in Phase 2

### A. D10AP Physical Address Map (`core-vm/include/vm_config.h`, `core-vm/src/d10ap_machine.cpp`)
| Region | Physical Base | Size | Purpose |
| :--- | :--- | :--- | :--- |
| **Guest DRAM** | `0x800000000` | `1536 MiB` (`0x60000000`) | Anonymous lazy `mmap` (`PROT_READ \| PROT_WRITE`) |
| **Apple UART0** | `0x20A0C0000` | `0x1000` | `UTRSTAT=0x010` (`0x6`), `UTXH=0x020` -> `DualLogger` + `VmWatchdog` |
| **NVMe / Virtual Disk** | `0x20C000000` | `0x10000` | Backed by `core-sandbox` (`ramdisk.d10ap.raw`) |
| **VirtIO / Slirp NIC** | `0x20D000000` | `0x10000` | Ethernet TX/RX bridged to `SlirpEngine` (`10.0.2.15`) |
| **Apple AIC** | `0x20E000000` | `0x10000` | `AIC_INFO=0x0000`, `WHOAMI=0x2000`, `IACK=0x2004`, `SW_SET=0x4000`, `MASK_SET=0x4100`, `MASK_CLR=0x4180` |
| **A10 System Timer** | `0x20E100000` | `0x1000` | `24 MHz` monotonic counter (`CNTFRQ_EL0 = 24000000`) |

### B. XNU Kernel Loader & Boot Args (`core-vm/include/xnu_loader.h`, `core-vm/src/xnu_loader.cpp`)
- Supports raw Mach-O 64-bit (`kernelcache.raw`), patched kernel (`kernelcache.d10ap.patched`), and `complzss` (`384B` header + Adler32 checksum + LZSS `N=4096, F=18`) inside `IM4P`.
- If `bvx2` (LZFSE) or no IPSW is present in `ios11_sandbox/firmware/`, automatically boots the deterministic **D10AP ARM64 Diagnostic Kernel Probe** exercising `UART0`, `AIC`, `boot_args`, and `libslirp` without crashing.
- Writes `AppleArm64BootArgs` (`Revision=2, Version=2, machineType=0x8010`, `v_width=750, v_height=1334, v_depth=32`) and passes `bootArgsPhys` in `X0` on vCPU0 entry.

### C. Userspace `libslirp` NAT (`core-vm/include/slirp_net.h`, `core-vm/src/slirp_net.cpp`)
- Pure userspace Ethernet II / ARP / DHCP (`10.0.2.15`, mask `255.255.255.0`, GW `10.0.2.2`, DNS `10.0.2.3` -> `1.1.1.1`) / ICMP Echo / UDP & TCP NAT using non-blocking Android POSIX `AF_INET` sockets (`INTERNET` permission only).
- Verified via `SlirpEngine::runNatLoopbackProbe()` (ARP reply + DHCP lease `10.0.2.15`).

### D. CI/CD Timeout Prevention (`.github/workflows/build-apk.yml`)
- `actions/cache@v4` caches Android SDK/NDK r25b, Cargo crates/target, `.ccache/`, `app/.cxx/`, and `core-vm/prebuilt/arm64-v8a/`.
- `core-vm/CMakeLists.txt` splits `xnu_loader`, `slirp_android`, and `d10ap_machine` into static libraries with `ccache` launcher enabled and `timeout-minutes: 25` guard.

---

## 2. CRITICAL DANGERS — DO NOT VIOLATE (CAUSES INSTANT CRASH / PANIC / CI FAILURE)

1. **NEVER allocate > `1536 MiB` Guest RAM or touch all pages eagerly with `memset`:**
   - Android 9 LMKD on HTC U11+ will `SIGKILL` the app immediately if RSS crosses ~1.7–1.8 GiB. Keep `MAP_PRIVATE | MAP_ANONYMOUS` lazy paging and always `munmap()` in `D10ApMachine::stop()`.
2. **NEVER add `PROT_EXEC` dynamic JIT pages without SELinux fallback:**
   - Android 9 `untrusted_app` / HTC Sense SELinux can deny `execmem` (`EACCES` / `SIGSEGV`). Keep the `D10AP` CPU loop free of mandatory `PROT_EXEC` allocations unless gated behind an explicit runtime `mprotect` probe.
3. **NEVER call `htonl()` / `htons()` inside `constexpr` in C++17:**
   - NDK Clang / GCC treats `htonl` as non-`constexpr` (`slirp_net.cpp` uses `inline`).
4. **NEVER block the Android UI thread on `D10ApMachine::start()` or `stop()`:**
   - Always start from `Dispatchers.Default`, and ensure `stop()` sets `running_ = false` before joining `vcpuWorkers_` and `netWorker_`, otherwise `MainActivity.onDestroy()` ANRs within 5 seconds.
5. **NEVER remove `System.loadLibrary("core_sandbox")` BEFORE `"core_vm"`:**
   - `libcore_vm.so` dynamically links against `libcore_sandbox.so`; reversing load order triggers immediate `UnsatisfiedLinkError` on Android 9.
6. **NEVER allow `tools/prepare_ipsw.py` or `core-sandbox` to dereference `..` above `ios11_sandbox/`:**
   - Always pass paths through `sandbox_resolve_path()`.

---

## 3. Agent TODO List for Phase 3 & Phase 4

### Phase 3: `Metal2GLES` GPU Acceleration Pipeline
- [ ] Integrate `SPIRV-Cross` (or C++17 Metal-IR -> GLSL ES `310 es` translator) into `core-vm/` as a cached static library (`libmetal2gles.a`).
- [ ] Connect guest `IOSurface` / `IOMobileFramebuffer` physical aperture (`guestPhysBase + 0x50000000`) to `AHardwareBuffer` (`750x1334 RGBA_8888`) zero-copy upload -> `eglCreateImageKHR` -> `glEGLImageTargetTexture2DOES`.
- [ ] Persist compiled OpenGL ES 3.1 shader binaries via `glGetProgramBinary` in `ios11_sandbox/shader_cache/` keyed by shader SHA-256.
- [ ] Implement SpringBoard heavy Gaussian Blur stubbing (`reduceShaderLoad` toggle) for Adreno 540 60Hz stability.
- [ ] Hook `Metal2GLES` frame presentation timestamps into `VmWatchdog::onGpuFramePresented()` (20s GPU hang guard).

### Phase 4: MIUI Game Turbo Floating Sidebar & 3-Second Snapshot
- [ ] Implement MIUI Game Turbo floating edge handle overlay inside `VmDisplayActivity` (no `SYSTEM_ALERT_WINDOW` needed if anchored within `VmDisplayActivity` root `FrameLayout`).
- [ ] Bidirectional Android <-> iOS 11 Clipboard sync bridge.
- [ ] Send Input drawer: Virtual Home, Power, Volume/Screenshot combo, and quick hardware text injector.
- [ ] 3-Second VM Snapshot (`snapshots/<slot>.zst` or raw sparse pages + CPU/AIC state dump) saving/restoring `D10ApMachine` state cleanly.
