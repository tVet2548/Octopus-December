#pragma once

#include <cstdint>

namespace iosvm {

// Target Guest Hardware: Apple iPhone 7 (iPhone9,1 / Board D10AP / SoC A10 Fusion t8010)
inline constexpr const char* kGuestModel = "iPhone9,1";
inline constexpr const char* kGuestBoard = "D10AP";
inline constexpr const char* kGuestIosVersion = "11.4.1 (15G77)";
inline constexpr uint32_t kGuestChipId = 0x8010;
inline constexpr uint32_t kGuestBoardId = 0x08;
inline constexpr uint64_t kGuestDramBase = 0x800000000ULL; // 40-bit PA Apple A10 DRAM base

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
inline constexpr uint64_t kWatchdogGpuHangMs = 20000ULL;
inline constexpr uint64_t kWatchdogBootWindowMs = 45000ULL;

} // namespace iosvm
