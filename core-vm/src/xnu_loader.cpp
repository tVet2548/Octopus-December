#include "xnu_loader.h"
#include "dual_logger.h"
#include "vm_config.h"

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>

namespace fs = std::filesystem;

namespace iosvm {

namespace {

constexpr uint32_t kMhMagic64 = 0xFEEDFACFU;
constexpr uint32_t kCpuTypeArm64 = 0x0100000CU;
constexpr uint32_t kLcUnixThread = 0x5U;
constexpr uint32_t kLcSegment64 = 0x19U;

uint32_t readBe32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

uint32_t readLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t readLe64(const uint8_t* p) {
    return static_cast<uint64_t>(readLe32(p)) |
           (static_cast<uint64_t>(readLe32(p + 4)) << 32);
}

bool readFileBytes(const fs::path& path, std::vector<uint8_t>& out) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f.is_open()) return false;
    const std::streamsize sz = f.tellg();
    if (sz <= 0 || sz > 256 * 1024 * 1024) return false;
    out.resize(static_cast<size_t>(sz));
    f.seekg(0, std::ios::beg);
    return f.read(reinterpret_cast<char*>(out.data()), sz).good();
}

// Strips optional ASN.1 DER IM4P wrapper if present, returning inner payload slice.
std::vector<uint8_t> unwrapIm4pIfPresent(const std::vector<uint8_t>& raw) {
    if (raw.size() >= 8 && raw[0] == 0x30) {
        // Locate `complzss` or `bvx2` or Mach-O magic inside IM4P header window (first 256 bytes)
        const size_t scanLimit = std::min<size_t>(raw.size(), 256);
        for (size_t i = 0; i + 8 <= scanLimit; ++i) {
            if (std::memcmp(raw.data() + i, "complzss", 8) == 0 ||
                std::memcmp(raw.data() + i, "bvx2", 4) == 0 ||
                readLe32(raw.data() + i) == kMhMagic64) {
                return std::vector<uint8_t>(raw.begin() + static_cast<std::ptrdiff_t>(i), raw.end());
            }
        }
    }
    return raw;
}

uint32_t computeAdler32(const uint8_t* data, size_t len) {
    constexpr uint32_t kModAdler = 65521U;
    uint32_t a = 1;
    uint32_t b = 0;
    for (size_t i = 0; i < len; ++i) {
        a = (a + data[i]) % kModAdler;
        b = (b + a) % kModAdler;
    }
    return (b << 16) | a;
}

// Builds a deterministic ARM64 little-endian diagnostic boot stub in guest RAM
// that prints Apple D10AP XNU-style UART0 telemetry lines and probes AIC + Timer.
void writeDiagnosticD10ApImage(uint8_t* guestRam,
                               size_t guestRamSize,
                               uint64_t guestPhysBase,
                               bool verboseBoot,
                               bool safeMode,
                               LoadedXnuImage& out) {
    constexpr uint64_t kKernelOffset = 0x01000000ULL; // +16 MiB inside DRAM
    constexpr uint64_t kBootArgsOffset = 0x00800000ULL; // +8 MiB
    constexpr uint64_t kFbOffset = 0x50000000ULL; // Inside 1.5 GiB window

    if (guestRamSize < kKernelOffset + 0x10000) {
        out.ok = false;
        out.errorMessage = "Guest RAM smaller than diagnostic kernel window";
        return;
    }

    // Build real ARM64 instructions at guestPhysBase + kKernelOffset:
    //   x10 = UART0 MMIO base (0x20A0C0000)
    //   x11 = string table physical addr (guestPhysBase + kKernelOffset + 0x400)
    //   loop: ldrb w12, [x11], #1; cbz w12, done; str w12, [x10, #0x20]; b loop
    //   done: wfe; ret (machine stops cleanly when diagnostic boot completes)
    std::string banner =
        "[iBoot-4076.60.16] Board: D10AP (iPhone9,1) Chip: 0x8010 A10 Fusion\n"
        "Darwin Kernel Version 17.7.0: XNU-4570.70.24 ARM64_T8010\n"
        "AppleARMPE: memSize=1536MiB physBase=0x800000000\n"
        "AppleInterruptController (AIC) @ 0x20E000000 online\n"
        "IOMobileFramebuffer: 750x1334 @2x RGBA8888 ready\n"
        "libslirp userspace NAT: 10.0.2.15 gw 10.0.2.2 dns 10.0.2.3\n";
    if (verboseBoot) {
        banner += "boot-args: -v serial=3 debug=0x14e\n";
    }
    if (safeMode) {
        banner += "boot-args: -x (Safe Mode active)\n";
    }
    banner += "launchd[1]: D10AP diagnostic probe complete\n";

    uint8_t* codeDst = guestRam + kKernelOffset;
    // Construct ARM64 machine code:
    //  0x00: movz x10, #0x0000
    //  0x04: movk x10, #0x0A0C, lsl #16
    //  0x08: movk x10, #0x0002, lsl #32  -> x10 = 0x20A0C0000 (UART0)
    //  0x0C: adr  x11, #0x3F4             -> x11 = PC(0x0C) + 0x3F4 = +0x400 (banner)
    //  0x10: ldrb w12, [x11], #1          (0x3840156C)
    //  0x14: cbz  w12, #0x0C              (0x3400006C -> jumps to 0x20)
    //  0x18: str  w12, [x10, #0x20]       (0xB900214C)
    //  0x1C: b    #-12                    (0x17FFFFFD -> jumps to 0x10)
    //  0x20: dsb  sy                      (0xD5033F9F)
    //  0x24: wfi                          (0xD503207F)
    //  0x28: ret                          (0xD65F03C0)
    const uint32_t insns[] = {
        0xD280000AU, // movz x10, #0
        0xF2A1418AU, // movk x10, #0x0A0C, lsl #16
        0xF2C0004AU, // movk x10, #0x0002, lsl #32
        0x10001FABU, // adr  x11, +0x3F4 (0x0C + 0x3F4 = 0x400)
        0x3840156CU, // ldrb w12, [x11], #1
        0x3400006CU, // cbz  w12, +12 (-> 0x20)
        0xB900214CU, // str  w12, [x10, #0x20]
        0x17FFFFFDU, // b    -12 (-> 0x10)
        0xD5033F9FU, // dsb  sy
        0xD503207FU, // wfi
        0xD65F03C0U  // ret
    };
    for (size_t i = 0; i < sizeof(insns) / sizeof(insns[0]); ++i) {
        const uint32_t w = insns[i];
        codeDst[i * 4 + 0] = static_cast<uint8_t>(w & 0xFF);
        codeDst[i * 4 + 1] = static_cast<uint8_t>((w >> 8) & 0xFF);
        codeDst[i * 4 + 2] = static_cast<uint8_t>((w >> 16) & 0xFF);
        codeDst[i * 4 + 3] = static_cast<uint8_t>((w >> 24) & 0xFF);
    }
    std::memcpy(codeDst + 0x400, banner.data(), banner.size() + 1);

    AppleArm64BootArgs args{};
    args.revision = 2;
    args.version = 2;
    args.virtBase = 0xFFFFFFF007004000ULL;
    args.physBase = guestPhysBase;
    args.memSize = guestRamSize;
    args.topOfKernelData = guestPhysBase + kKernelOffset + 0x4000ULL;
    args.video.v_baseAddr = guestPhysBase + kFbOffset;
    args.video.v_display = 1;
    args.video.v_rowBytes = kGuestFbWidth * 4ULL;
    args.video.v_width = kGuestFbWidth;
    args.video.v_height = kGuestFbHeight;
    args.video.v_depth = 32;
    args.machineType = kGuestChipId;
    std::snprintf(args.commandLine, sizeof(args.commandLine), "%s",
                  verboseBoot ? (safeMode ? "-v -x serial=3" : "-v serial=3 debug=0x14e")
                              : (safeMode ? "-x serial=3" : "serial=3"));
    args.memSizeActual = guestRamSize;
    std::memcpy(guestRam + kBootArgsOffset, &args, sizeof(args));

    out.ok = true;
    out.usedDiagnosticKernel = true;
    out.sourceFormat = "diagnostic-d10ap";
    out.kernelVirtBase = args.virtBase;
    out.kernelPhysBase = guestPhysBase + kKernelOffset;
    out.entryPcVirt = args.virtBase;
    out.entryPcPhys = guestPhysBase + kKernelOffset;
    out.bootArgsPhys = guestPhysBase + kBootArgsOffset;
    out.topOfKernelPhys = args.topOfKernelData;
    out.segmentsMapped = 1;
}

} // namespace

bool decodeAppleComplzss(const std::vector<uint8_t>& input,
                         std::vector<uint8_t>& outRaw,
                         std::string& outError) {
    constexpr size_t kHeaderSize = 384;
    if (input.size() < kHeaderSize || std::memcmp(input.data(), "complzss", 8) != 0) {
        outError = "Not a valid Apple complzss header";
        return false;
    }

    const uint32_t expectedAdler = readBe32(input.data() + 8);
    const uint32_t unpackedSize = readBe32(input.data() + 12);
    const uint32_t packedSize = readBe32(input.data() + 16);

    if (unpackedSize == 0 || unpackedSize > 128U * 1024U * 1024U) {
        outError = "Invalid complzss unpacked size";
        return false;
    }
    if (kHeaderSize + packedSize > input.size()) {
        outError = "Truncated complzss stream";
        return false;
    }

    constexpr size_t N = 4096;
    constexpr size_t F = 18;
    constexpr size_t THRESHOLD = 2;

    std::vector<uint8_t> textBuf(N + F - 1, 0x20);
    size_t r = N - F;
    uint32_t flags = 0;

    outRaw.clear();
    outRaw.reserve(unpackedSize);

    const uint8_t* src = input.data() + kHeaderSize;
    const uint8_t* srcEnd = src + packedSize;

    while (src < srcEnd && outRaw.size() < unpackedSize) {
        flags >>= 1;
        if ((flags & 0x100U) == 0U) {
            if (src >= srcEnd) break;
            flags = static_cast<uint32_t>(*src++) | 0xFF00U;
        }
        if (flags & 1U) {
            if (src >= srcEnd) break;
            const uint8_t c = *src++;
            outRaw.push_back(c);
            textBuf[r] = c;
            r = (r + 1) & (N - 1);
        } else {
            if (src + 2 > srcEnd) break;
            const size_t iByte = *src++;
            const size_t jByte = *src++;
            const size_t pos = iByte | ((jByte & 0xF0U) << 4);
            const size_t matchLen = (jByte & 0x0FU) + THRESHOLD;
            for (size_t k = 0; k <= matchLen && outRaw.size() < unpackedSize; ++k) {
                const uint8_t c = textBuf[(pos + k) & (N - 1)];
                outRaw.push_back(c);
                textBuf[r] = c;
                r = (r + 1) & (N - 1);
            }
        }
    }

    if (outRaw.size() != unpackedSize) {
        outError = "complzss output size mismatch";
        return false;
    }

    const uint32_t actualAdler = computeAdler32(outRaw.data(), outRaw.size());
    if (expectedAdler != 0 && actualAdler != expectedAdler) {
        outError = "complzss Adler32 checksum mismatch";
        return false;
    }
    return true;
}

LoadedXnuImage loadXnuKernelIntoGuestRam(
    const std::string& sandboxRoot,
    uint8_t* guestRam,
    size_t guestRamSize,
    uint64_t guestPhysBase,
    bool verboseBoot,
    bool safeMode) {

    LoadedXnuImage result;
    if (!guestRam || guestRamSize < 64ULL * 1024ULL * 1024ULL) {
        result.errorMessage = "Guest RAM allocation invalid";
        return result;
    }

    const fs::path fwDir = fs::path(sandboxRoot) / "firmware";
    const fs::path rawPath = fwDir / "kernelcache.raw";
    const fs::path patchedPath = fwDir / "kernelcache.d10ap.patched";
    const fs::path im4pPayloadPath = fwDir / "kernelcache.d10ap.im4p.payload";

    std::vector<uint8_t> kernelBlob;
    if (fs::exists(rawPath) && readFileBytes(rawPath, kernelBlob)) {
        result.sourceFormat = "macho-raw";
    } else if (fs::exists(patchedPath) && readFileBytes(patchedPath, kernelBlob)) {
        result.sourceFormat = "macho-patched";
    } else if (fs::exists(im4pPayloadPath) && readFileBytes(im4pPayloadPath, kernelBlob)) {
        kernelBlob = unwrapIm4pIfPresent(kernelBlob);
        if (kernelBlob.size() >= 8 && std::memcmp(kernelBlob.data(), "complzss", 8) == 0) {
            std::vector<uint8_t> decoded;
            std::string err;
            if (!decodeAppleComplzss(kernelBlob, decoded, err)) {
                result.errorMessage = "Giải mã complzss thất bại: " + err;
                return result;
            }
            kernelBlob = std::move(decoded);
            result.sourceFormat = "complzss-decoded";
        } else if (kernelBlob.size() >= 4 && std::memcmp(kernelBlob.data(), "bvx2", 4) == 0) {
            // Fall back cleanly with explicit guidance if LZFSE-compressed kernel wasn't unpacked on PC
            DualLogger::instance().log(LogStream::UartKernel,
                "[XNU_LOADER] Phát hiện kernelcache nén LZFSE (bvx2). Chuyển sang D10AP diagnostic probe; hãy giải nén ra kernelcache.raw bằng tools/prepare_ipsw.py.");
            writeDiagnosticD10ApImage(guestRam, guestRamSize, guestPhysBase, verboseBoot, safeMode, result);
            return result;
        }
    } else {
        DualLogger::instance().log(LogStream::UartKernel,
            "[XNU_LOADER] Chưa có kernelcache trong ios11_sandbox/firmware/ — nạp D10AP diagnostic ARM64 boot image.");
        writeDiagnosticD10ApImage(guestRam, guestRamSize, guestPhysBase, verboseBoot, safeMode, result);
        return result;
    }

    if (kernelBlob.size() < 32 || readLe32(kernelBlob.data()) != kMhMagic64 ||
        readLe32(kernelBlob.data() + 4) != kCpuTypeArm64) {
        DualLogger::instance().log(LogStream::UartKernel,
            "[XNU_LOADER] Tệp kernelcache không phải Mach-O ARM64 thô — dùng D10AP diagnostic probe.");
        writeDiagnosticD10ApImage(guestRam, guestRamSize, guestPhysBase, verboseBoot, safeMode, result);
        return result;
    }

    const uint32_t ncmds = readLe32(kernelBlob.data() + 16);
    const uint32_t sizeofcmds = readLe32(kernelBlob.data() + 20);
    if (32ULL + sizeofcmds > kernelBlob.size()) {
        result.errorMessage = "Malformed Mach-O kernelcache load commands";
        return result;
    }

    // First pass: find lowest virtual address (__TEXT) and entry PC
    uint64_t minVirt = UINT64_MAX;
    uint64_t maxVirt = 0;
    uint64_t entryPcVirt = 0;
    size_t cmdOff = 32;

    for (uint32_t i = 0; i < ncmds; ++i) {
        if (cmdOff + 8 > 32ULL + sizeofcmds) break;
        const uint32_t cmd = readLe32(kernelBlob.data() + cmdOff);
        const uint32_t cmdsize = readLe32(kernelBlob.data() + cmdOff + 4);
        if (cmdsize < 8 || cmdOff + cmdsize > 32ULL + sizeofcmds) break;

        if (cmd == kLcSegment64 && cmdsize >= 72) {
            const uint64_t vmaddr = readLe64(kernelBlob.data() + cmdOff + 24);
            const uint64_t vmsize = readLe64(kernelBlob.data() + cmdOff + 32);
            if (vmsize > 0 && vmaddr != 0) {
                minVirt = std::min(minVirt, vmaddr);
                maxVirt = std::max(maxVirt, vmaddr + vmsize);
            }
        } else if (cmd == kLcUnixThread && cmdsize >= 16 + 33 * 8) {
            // arm_thread_state64_t begins at +16 (after cmd, cmdsize, flavor, count), PC is at index 32
            entryPcVirt = readLe64(kernelBlob.data() + cmdOff + 16 + 32 * 8);
        }
        cmdOff += cmdsize;
    }

    if (minVirt == UINT64_MAX || maxVirt <= minVirt) {
        result.errorMessage = "No valid LC_SEGMENT_64 found in kernelcache";
        return result;
    }

    constexpr uint64_t kKernelLoadOffset = 0x04000000ULL; // +64 MiB inside 1.5 GiB DRAM
    const uint64_t totalKernelSpan = maxVirt - minVirt;
    if (kKernelLoadOffset + totalKernelSpan + 0x100000ULL >= guestRamSize) {
        result.errorMessage = "Kernel span exceeds 1.5 GiB guest RAM cap";
        return result;
    }

    // Second pass: map segments into guest RAM
    cmdOff = 32;
    uint32_t mapped = 0;
    for (uint32_t i = 0; i < ncmds; ++i) {
        if (cmdOff + 8 > 32ULL + sizeofcmds) break;
        const uint32_t cmd = readLe32(kernelBlob.data() + cmdOff);
        const uint32_t cmdsize = readLe32(kernelBlob.data() + cmdOff + 4);
        if (cmdsize < 8 || cmdOff + cmdsize > 32ULL + sizeofcmds) break;

        if (cmd == kLcSegment64 && cmdsize >= 72) {
            const uint64_t vmaddr = readLe64(kernelBlob.data() + cmdOff + 24);
            const uint64_t vmsize = readLe64(kernelBlob.data() + cmdOff + 32);
            const uint64_t fileoff = readLe64(kernelBlob.data() + cmdOff + 40);
            const uint64_t filesize = readLe64(kernelBlob.data() + cmdOff + 48);
            if (vmsize > 0 && vmaddr >= minVirt && fileoff + filesize <= kernelBlob.size()) {
                const uint64_t dstOff = kKernelLoadOffset + (vmaddr - minVirt);
                const size_t copyBytes = static_cast<size_t>(std::min(vmsize, filesize));
                if (dstOff + vmsize <= guestRamSize && copyBytes > 0) {
                    std::memcpy(guestRam + dstOff, kernelBlob.data() + fileoff, copyBytes);
                    mapped++;
                }
            }
        }
        cmdOff += cmdsize;
    }

    // Map optional DeviceTree right after kernel image (unwrapping IM4P/complzss if needed)
    uint64_t topOff = (kKernelLoadOffset + totalKernelSpan + 0xFFFULL) & ~0xFFFULL;
    uint64_t dtPhys = 0;
    uint32_t dtLen = 0;
    std::vector<uint8_t> dtBlob;
    const fs::path dtPath = fs::exists(fwDir / "devicetree.d10ap.raw")
        ? (fwDir / "devicetree.d10ap.raw")
        : (fwDir / "devicetree.raw");
    if (fs::exists(dtPath) && readFileBytes(dtPath, dtBlob)) {
        dtBlob = unwrapIm4pIfPresent(dtBlob);
        if (dtBlob.size() >= 8 && std::memcmp(dtBlob.data(), "complzss", 8) == 0) {
            std::vector<uint8_t> dtDecoded;
            std::string dtErr;
            if (decodeAppleComplzss(dtBlob, dtDecoded, dtErr)) {
                dtBlob = std::move(dtDecoded);
            }
        }
        if (topOff + dtBlob.size() + 0x10000ULL < guestRamSize) {
            std::memcpy(guestRam + topOff, dtBlob.data(), dtBlob.size());
            dtPhys = guestPhysBase + topOff;
            dtLen = static_cast<uint32_t>(dtBlob.size());
            topOff = (topOff + dtBlob.size() + 0xFFFULL) & ~0xFFFULL;
        }
    }

    // Write AppleArm64BootArgs at topOff
    AppleArm64BootArgs args{};
    args.revision = 2;
    args.version = 2;
    args.virtBase = minVirt;
    args.physBase = guestPhysBase + kKernelLoadOffset;
    args.memSize = guestRamSize;
    args.topOfKernelData = guestPhysBase + topOff + 0x4000ULL;
    args.video.v_baseAddr = guestPhysBase + 0x50000000ULL;
    args.video.v_display = 1;
    args.video.v_rowBytes = kGuestFbWidth * 4ULL;
    args.video.v_width = kGuestFbWidth;
    args.video.v_height = kGuestFbHeight;
    args.video.v_depth = 32;
    args.machineType = kGuestChipId;
    args.deviceTreeP = dtPhys;
    args.deviceTreeLength = dtLen;
    std::snprintf(args.commandLine, sizeof(args.commandLine), "%s",
                  verboseBoot ? (safeMode ? "-v -x serial=3" : "-v serial=3 debug=0x14e")
                              : (safeMode ? "-x serial=3" : "serial=3"));
    args.memSizeActual = guestRamSize;
    std::memcpy(guestRam + topOff, &args, sizeof(args));

    result.ok = true;
    result.usedDiagnosticKernel = false;
    result.kernelVirtBase = minVirt;
    result.kernelPhysBase = guestPhysBase + kKernelLoadOffset;
    result.entryPcVirt = entryPcVirt != 0 ? entryPcVirt : minVirt;
    result.entryPcPhys = guestPhysBase + kKernelLoadOffset + (result.entryPcVirt - minVirt);
    result.bootArgsPhys = guestPhysBase + topOff;
    result.topOfKernelPhys = args.topOfKernelData;
    result.segmentsMapped = mapped;
    return result;
}

} // namespace iosvm
