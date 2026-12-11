#pragma once

#include <cstdint>

namespace iosvm {

// Target Guest Hardware: Apple iPhone 7 (iPhone9,1 / Board D10AP / SoC A10 Fusion t8010)
inline constexpr const char* kGuestModel = "iPhone9,1";
inline constexpr const char* kGuestBoard = "D10AP";
inline constexpr const char* kGuestIosVersion = "11.4.1 (15G77)";
inline constexpr uint32_t kGuestChipId = 0x8010;
inline constexpr uint32_t kGuestBoardId = 0x08;
inline constexpr uint64_t kGuestMidrEl1 = 0x610F0020ULL; // Apple Hurricane/Zephyr A10
inline constexpr uint64_t kGuestCntFrqHz = 24000000ULL; // 24 MHz Apple A10 System Timer
inline constexpr uint64_t kGuestDramBase = 0x800000000ULL; // 40-bit PA Apple A10 DRAM base

// D10AP Physical MMIO Aperture
inline constexpr uint64_t kD10ApUart0Base = 0x20A0C0000ULL;
inline constexpr uint64_t kD10ApUart0Size = 0x1000ULL;
inline constexpr uint64_t kD10ApNvmeDiskBase = 0x20C000000ULL;
inline constexpr uint64_t kD10ApNvmeDiskSize = 0x10000ULL;
inline constexpr uint64_t kD10ApSlirpNicBase = 0x20D000000ULL;
inline constexpr uint64_t kD10ApSlirpNicSize = 0x10000ULL;
inline constexpr uint64_t kD10ApAicBase = 0x20E000000ULL;
inline constexpr uint64_t kD10ApAicSize = 0x10000ULL;
inline constexpr uint64_t kD10ApTimerBase = 0x20E100000ULL;
inline constexpr uint64_t kD10ApTimerSize = 0x1000ULL;
inline constexpr uint64_t kD10ApPmgrBase = 0x20E020000ULL;
inline constexpr uint64_t kD10ApPmgrSize = 0xE0000ULL; // Covers T8010 PMGR PS regs through 0x20E0FFFFF
inline constexpr uint64_t kD10ApPmuGpioBase = 0x20E140000ULL;
inline constexpr uint64_t kD10ApPmuGpioSize = 0x4000ULL;
inline constexpr uint64_t kD10ApWdtBase = 0x2102B0000ULL;
inline constexpr uint64_t kD10ApWdtSize = 0x10000ULL;
inline constexpr uint64_t kD10ApAmccBase = 0x200000000ULL;
inline constexpr uint64_t kD10ApAmccSize = 0x00800000ULL; // AMCC / MCC / KTRR aperture
inline constexpr uint64_t kD10ApSocMmioBase = 0x200000000ULL;
inline constexpr uint64_t kD10ApSocMmioEnd = 0x280000000ULL;
inline constexpr uint64_t kD10ApParavirtBase = 0x20F000000ULL;
inline constexpr uint64_t kD10ApParavirtSize = 0x10000ULL;

// Hard RAM Cap for HTC U11+ (Snapdragon 835, Android 9 LMKD safe ceiling)
inline constexpr uint64_t kVmMaxGuestRamBytes = 1536ULL * 1024ULL * 1024ULL; // 1.5 GiB
inline constexpr uint32_t kVmMaxGuestRamMiB = 1536U;

// Virtual Display IOMobileFramebuffer (native 750x1334 @2x, 16:9)
inline constexpr uint32_t kGuestFbWidth = 750U;
inline constexpr uint32_t kGuestFbHeight = 1334U;
inline constexpr uint32_t kGuestTargetFps = 60U;

// Touch & 3D Touch thresholds
inline constexpr uint32_t kMaxTouchPointers = 5U;
inline constexpr uint64_t kThreeDTouchHoldMs = 350ULL;
inline constexpr float kThreeDTouchSizeThreshold = 0.24f;

// libslirp Userspace NAT subnet
inline constexpr const char* kSlirpGuestIp = "10.0.2.15";
inline constexpr const char* kSlirpGatewayIp = "10.0.2.2";
inline constexpr const char* kSlirpDnsIp = "10.0.2.3";

// Watchdog thresholds (milliseconds)
inline constexpr uint64_t kWatchdogUartWarnMs = 15000ULL;
inline constexpr uint64_t kWatchdogUartHangMs = 30000ULL;
inline constexpr uint64_t kWatchdogUartProgressHangMs = 120000ULL;
inline constexpr uint64_t kWatchdogGpuHangMs = 20000ULL;
inline constexpr uint64_t kWatchdogBootWindowMs = 45000ULL;

} // namespace iosvm
