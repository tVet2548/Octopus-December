#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace iosvm {

struct AppleBootVideo {
    uint64_t v_baseAddr;
    uint64_t v_display;
    uint64_t v_rowBytes;
    uint64_t v_width;
    uint64_t v_height;
    uint64_t v_depth;
};

struct AppleArm64BootArgs {
    uint16_t revision;
    uint16_t version;
    uint64_t virtBase;
    uint64_t physBase;
    uint64_t memSize;
    uint64_t topOfKernelData;
    AppleBootVideo video;
    uint32_t machineType;
    uint64_t deviceTreeP;
    uint32_t deviceTreeLength;
    char commandLine[256];
    uint64_t bootFlags;
    uint64_t memSizeActual;
};

static_assert(offsetof(AppleArm64BootArgs, virtBase) == 8, "XNU boot_args virtBase offset mismatch");
static_assert(offsetof(AppleArm64BootArgs, deviceTreeP) == 96, "XNU boot_args deviceTreeP offset mismatch");
static_assert(offsetof(AppleArm64BootArgs, bootFlags) == 368, "XNU boot_args bootFlags offset mismatch");
static_assert(sizeof(AppleArm64BootArgs) == 384, "XNU boot_args size mismatch");

struct LoadedXnuImage {
    bool ok = false;
    bool usedDiagnosticKernel = false;
    std::string sourceFormat; // "macho-raw", "complzss-decoded", "diagnostic-d10ap"
    uint64_t entryPcVirt = 0;
    uint64_t entryPcPhys = 0;
    uint64_t kernelVirtBase = 0;
    uint64_t kernelPhysBase = 0;
    uint64_t bootArgsPhys = 0;
    uint64_t topOfKernelPhys = 0;
    uint32_t segmentsMapped = 0;
    std::string errorMessage;
};

/// Decodes Apple `complzss` compressed kernel payload into raw Mach-O bytes.
bool decodeAppleComplzss(const std::vector<uint8_t>& input,
                         std::vector<uint8_t>& outRaw,
                         std::string& outError);

/// Loads kernelcache (`kernelcache.raw` or `kernelcache.d10ap.im4p.payload`) + DeviceTree
/// into guest physical RAM (`guestRam`, `guestRamSize`), writing AppleArm64BootArgs.
/// If no IPSW firmware exists yet, builds an in-memory D10AP ARM64 diagnostic boot image
/// that exercises MMIO UART0, AIC, Timer, and libslirp probes cleanly.
LoadedXnuImage loadXnuKernelIntoGuestRam(
    const std::string& sandboxRoot,
    uint8_t* guestRam,
    size_t guestRamSize,
    uint64_t guestPhysBase,
    bool verboseBoot,
    bool safeMode);

} // namespace iosvm
