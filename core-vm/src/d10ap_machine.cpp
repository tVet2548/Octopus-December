#include "d10ap_machine.h"
#include "dual_logger.h"
#include "sandbox_ffi.h"
#include "vm_config.h"

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>

namespace fs = std::filesystem;

namespace iosvm {

namespace {

uint64_t steadyNowMs() {
    using namespace std::chrono;
    return static_cast<uint64_t>(
        duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count());
}

uint64_t monotonicCounterTicks() {
    struct timespec ts{};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return static_cast<uint64_t>(ts.tv_sec) * kGuestCntFrqHz +
               (static_cast<uint64_t>(ts.tv_nsec) * 24ULL) / 1000ULL;
    }
    const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
    return static_cast<uint64_t>((ns * 24LL) / 1000LL);
}

constexpr uint32_t encodeSysReg(uint32_t op0, uint32_t op1, uint32_t crn, uint32_t crm, uint32_t op2) {
    return ((op0 & 1U) << 14) | ((op1 & 7U) << 11) | ((crn & 15U) << 7) |
           ((crm & 15U) << 3) | (op2 & 7U);
}

int64_t signExtend(uint64_t val, int bits) {
    const uint64_t shift = 64 - static_cast<uint64_t>(bits);
    return static_cast<int64_t>(val << shift) >> shift;
}

uint32_t floatToBits(float f) {
    uint32_t u = 0;
    std::memcpy(&u, &f, 4);
    return u;
}

float bitsToFloat(uint32_t u) {
    float f = 0.0f;
    std::memcpy(&f, &u, 4);
    return f;
}

uint64_t doubleToBits(double d) {
    uint64_t u = 0;
    std::memcpy(&u, &d, 8);
    return u;
}

double bitsToDouble(uint64_t u) {
    double d = 0.0;
    std::memcpy(&d, &u, 8);
    return d;
}

uint64_t decodeFpImm64(uint32_t imm8, bool isDouble) {
    const uint64_t sign = (imm8 >> 7) & 1ULL;
    const uint64_t expBit = (imm8 >> 6) & 1ULL;
    const uint64_t expRest = (imm8 >> 4) & 3ULL;
    const uint64_t frac = imm8 & 0xFULL;
    if (isDouble) {
        const uint64_t exp = ((expBit ^ 1ULL) << 10) | (expBit ? 0x3FCULL : 0ULL) | expRest;
        return (sign << 63) | (exp << 52) | (frac << 48);
    }
    const uint64_t exp = ((expBit ^ 1ULL) << 7) | (expBit ? 0x7CULL : 0ULL) | expRest;
    return (sign << 31) | (exp << 23) | (frac << 19);
}

uint64_t expandAdvSimdModImm64(uint32_t op, uint32_t cmode, uint32_t abcdefgh) {
    const uint64_t imm = abcdefgh & 0xFFULL;
    const uint32_t sel = (cmode >> 1) & 0x7U;
    uint64_t lane32 = 0;
    if (sel <= 3U) {
        lane32 = imm << (sel * 8U);
        if (op != 0U && ((cmode & 1U) == 0U)) {
            lane32 = (~lane32) & 0xFFFFFFFFULL;
        }
        return (lane32 << 32) | lane32;
    }
    if (sel == 4U || sel == 5U) {
        const uint64_t lane16 = imm << ((sel == 5U) ? 8U : 0U);
        const uint64_t mask16 = (op != 0U && ((cmode & 1U) == 0U)) ? (~lane16 & 0xFFFFULL) : lane16;
        return mask16 | (mask16 << 16) | (mask16 << 32) | (mask16 << 48);
    }
    if (cmode == 12U || cmode == 13U) {
        const uint64_t ones = (cmode == 12U) ? 0xFFULL : 0xFFFFULL;
        const uint32_t sh = (cmode == 12U) ? 8U : 16U;
        lane32 = (imm << sh) | ones;
        if (op != 0U) lane32 = (~lane32) & 0xFFFFFFFFULL;
        return (lane32 << 32) | lane32;
    }
    if (cmode == 14U) {
        if (op == 0U) {
            uint64_t out = 0;
            for (int i = 0; i < 8; ++i) out |= (imm << (i * 8));
            return out;
        }
        uint64_t out = 0;
        for (int b = 0; b < 8; ++b) {
            if ((imm >> b) & 1ULL) out |= (0xFFULL << (b * 8));
        }
        return out;
    }
    // cmode == 15: FMOV vector imm
    const uint64_t fpBits = decodeFpImm64(static_cast<uint32_t>(imm), op != 0U);
    return (op != 0U) ? fpBits : ((fpBits << 32) | fpBits);
}

uint64_t applyShift64(uint64_t v, uint32_t shiftType, uint32_t amount, bool is64) {
    if (!is64) v &= 0xFFFFFFFFULL;
    const uint32_t maxW = is64 ? 64U : 32U;
    amount %= maxW;
    if (amount == 0) return v;
    switch (shiftType & 0x3U) {
        case 0: // LSL
            return is64 ? (v << amount) : ((v << amount) & 0xFFFFFFFFULL);
        case 1: // LSR
            return v >> amount;
        case 2: // ASR
            if (is64) {
                return static_cast<uint64_t>(static_cast<int64_t>(v) >> amount);
            }
            return static_cast<uint64_t>(static_cast<int32_t>(v) >> amount) & 0xFFFFFFFFULL;
        default: // ROR
            return is64 ? ((v >> amount) | (v << (64U - amount)))
                        : (((v >> amount) | (v << (32U - amount))) & 0xFFFFFFFFULL);
    }
}

uint64_t extendValue(uint64_t v, uint32_t option, uint32_t shiftAmt, bool is64) {
    uint64_t ext = 0;
    switch (option & 0x7U) {
        case 0: ext = v & 0xFFULL; break;                                               // UXTB
        case 1: ext = v & 0xFFFFULL; break;                                             // UXTH
        case 2: ext = v & 0xFFFFFFFFULL; break;                                         // UXTW
        case 3: ext = v; break;                                                         // UXTX
        case 4: ext = static_cast<uint64_t>(static_cast<int8_t>(v & 0xFFULL)); break;   // SXTB
        case 5: ext = static_cast<uint64_t>(static_cast<int16_t>(v & 0xFFFFULL)); break;// SXTH
        case 6: ext = static_cast<uint64_t>(static_cast<int32_t>(v & 0xFFFFFFFFULL)); break; // SXTW
        default: ext = v; break;                                                        // SXTX
    }
    ext = (shiftAmt > 0 && shiftAmt <= 4) ? (ext << shiftAmt) : ext;
    return is64 ? ext : (ext & 0xFFFFFFFFULL);
}

uint32_t computeNzcvLogic(uint64_t res, bool is64) {
    uint32_t flags = 0;
    if (!is64) res &= 0xFFFFFFFFULL;
    if (res == 0) flags |= (1U << 30);
    if ((is64 ? (res >> 63) : (res >> 31)) & 1U) flags |= (1U << 31);
    return flags;
}

uint32_t computeNzcvAdd(uint64_t a, uint64_t b, uint64_t res, bool is64) {
    if (!is64) {
        a &= 0xFFFFFFFFULL;
        b &= 0xFFFFFFFFULL;
        res &= 0xFFFFFFFFULL;
    }
    uint32_t flags = computeNzcvLogic(res, is64);
    const bool carry = is64 ? (res < a) : (static_cast<uint32_t>(res) < static_cast<uint32_t>(a));
    if (carry) flags |= (1U << 29);
    const uint32_t signShift = is64 ? 63U : 31U;
    const bool overflow = (((~(a ^ b) & (a ^ res)) >> signShift) & 1ULL) != 0ULL;
    if (overflow) flags |= (1U << 28);
    return flags;
}

uint32_t computeNzcvSub(uint64_t a, uint64_t b, uint64_t res, bool is64) {
    if (!is64) {
        a &= 0xFFFFFFFFULL;
        b &= 0xFFFFFFFFULL;
        res &= 0xFFFFFFFFULL;
    }
    uint32_t flags = computeNzcvLogic(res, is64);
    const bool notBorrow = is64 ? (a >= b) : (static_cast<uint32_t>(a) >= static_cast<uint32_t>(b));
    if (notBorrow) flags |= (1U << 29);
    const uint32_t signShift = is64 ? 63U : 31U;
    const bool overflow = ((((a ^ b) & (a ^ res)) >> signShift) & 1ULL) != 0ULL;
    if (overflow) flags |= (1U << 28);
    return flags;
}

bool checkCondition(uint32_t cond, uint32_t nzcv) {
    const bool N = (nzcv >> 31) & 1U;
    const bool Z = (nzcv >> 30) & 1U;
    const bool C = (nzcv >> 29) & 1U;
    const bool V = (nzcv >> 28) & 1U;
    bool res = false;
    switch (cond & 0xEU) {
        case 0x0: res = Z; break;                  // EQ / NE
        case 0x2: res = C; break;                  // CS / CC
        case 0x4: res = N; break;                  // MI / PL
        case 0x6: res = V; break;                  // VS / VC
        case 0x8: res = C && !Z; break;            // HI / LS
        case 0xA: res = (N == V); break;           // GE / LT
        case 0xC: res = !Z && (N == V); break;     // GT / LE
        default:  res = true; break;               // AL / NV
    }
    return (cond & 1U) ? !res : res;
}

uint64_t rorN(uint64_t val, uint32_t shift, uint32_t width) {
    const uint64_t mask = (width == 64U) ? ~0ULL : ((1ULL << width) - 1ULL);
    val &= mask;
    shift %= width;
    if (shift == 0) return val;
    return ((val >> shift) | (val << (width - shift))) & mask;
}

// ARMv8 DecodeBitMasks helper for Bitwise Immediate & Bitfield instructions
bool decodeBitMasks(uint32_t nBit, uint32_t imms, uint32_t immr, bool is64,
                    uint64_t& outWmask, uint64_t& outTmask) {
    const uint32_t encoded = (nBit << 6) | (~imms & 0x3FU);
    if (encoded == 0) return false;
    int len = 0;
    for (int i = 6; i >= 0; --i) {
        if ((encoded >> i) & 1U) {
            len = i;
            break;
        }
    }
    if (len < 1) return false;
    const uint32_t esize = 1U << len;
    if (!is64 && esize > 32U) return false;
    const uint32_t levels = esize - 1U;
    const uint32_t s = imms & levels;
    const uint32_t r = immr & levels;
    if (s == levels) return false;

    const uint32_t diff = (s - r) & levels;
    const uint64_t welem = (s + 1U >= 64U) ? ~0ULL : ((1ULL << (s + 1U)) - 1ULL);
    const uint64_t telem = (diff + 1U >= 64U) ? ~0ULL : ((1ULL << (diff + 1U)) - 1ULL);

    const uint64_t wRot = rorN(welem, r, esize);
    uint64_t wOut = 0;
    uint64_t tOut = 0;
    const uint32_t totalBits = is64 ? 64U : 32U;
    for (uint32_t pos = 0; pos < totalBits; pos += esize) {
        wOut |= (wRot << pos);
        tOut |= (telem << pos);
    }
    outWmask = wOut;
    outTmask = tOut;
    return true;
}

} // namespace

D10ApMachine::~D10ApMachine() {
    stop();
}

bool D10ApMachine::start(const VmBootConfig& cfg) {
    stop();

    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        config_ = cfg;
        lastError_.clear();
        haltReason_.clear();
        unhandledOpcode_ = 0;
        unhandledOpcodePc_ = 0;
        fatalHaltTriggered_.store(false);
        traceDumpRequested_.store(false);
        traceDumped_.store(false);
        uartLineBuf_.clear();
        uartLinesCount_ = 0;
        uartRegs_.fill(0U);
        insnCount_.store(0);
        gpuFramesPresented_.store(0);
        guestFbWrites_.store(0);
        springBoardReady_.store(false);
        guestOwnsFramebuffer_.store(false);
        displayAsleep_.store(false);
        guestVolumePercent_.store(65U);
        reduceShaderLoad_.store(cfg.reduceShaderLoad);
        lastTouchLogMs_ = 0;
        restoredUptimeOffsetMs_ = 0;
        aic_ = AicState{};
        nvmeRegs_ = NvmeMmioRegs{};
        slirpNicRegs_ = SlirpNicMmioRegs{};
        vcpu0Snapshot_ = Arm64VcpuState{};
        bootStartSteadyMs_ = steadyNowMs();
        fbOffset_ = 0x50000000ULL;
    }

    DualLogger::instance().initialize(cfg.sandboxRoot + "/logs");
    sandbox_init(cfg.sandboxRoot.c_str());

    // Strict 1.5 GiB guest RAM cap via anonymous lazy mmap
    guestRamSize_ = static_cast<size_t>(kVmMaxGuestRamBytes);
    void* mapped = mmap(nullptr, guestRamSize_, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapped == MAP_FAILED) {
        std::lock_guard<std::mutex> lock(stateMutex_);
        lastError_ = "Không thể cấp phát vùng nhớ 1.5GB cho Guest RAM";
        haltReason_ = lastError_;
        guestRam_ = nullptr;
        guestRamSize_ = 0;
        return false;
    }
    guestRam_ = static_cast<uint8_t*>(mapped);
    dirtyBlocks_.assign(guestRamSize_ / kSnapshotBlockSize, 0U);

    // Load real XNU ARM64 Mach-O kernelcache (NO dummy/fake fallback!)
    LoadedXnuImage stagedKernel = loadXnuKernelIntoGuestRam(
        cfg.sandboxRoot,
        guestRam_,
        guestRamSize_,
        kGuestDramBase,
        cfg.verboseBoot,
        cfg.safeMode);

    if (!stagedKernel.ok) {
        std::lock_guard<std::mutex> lock(stateMutex_);
        loadedKernel_ = std::move(stagedKernel);
        lastError_ = loadedKernel_.errorMessage;
        haltReason_ = loadedKernel_.errorMessage;
        munmap(guestRam_, guestRamSize_);
        guestRam_ = nullptr;
        guestRamSize_ = 0;
        dirtyBlocks_.clear();
        return false;
    }

    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        loadedKernel_ = std::move(stagedKernel);
        if (loadedKernel_.kernelPhysBase >= kGuestDramBase) {
            const uint64_t kOff = loadedKernel_.kernelPhysBase - kGuestDramBase;
            const size_t kSpan = loadedKernel_.topOfKernelPhys > loadedKernel_.kernelPhysBase
                ? static_cast<size_t>(loadedKernel_.topOfKernelPhys - loadedKernel_.kernelPhysBase)
                : 0x20000U;
            markRamDirty(kOff, kSpan);
        }
        if (loadedKernel_.bootArgsPhys >= kGuestDramBase) {
            markRamDirty(loadedKernel_.bootArgsPhys - kGuestDramBase, 0x4000U);
        }
    }

    // Bind lazy POSIX pread() NVMe backing to ios11_rootfs.img (0 extra RAM)
    char resolvedBuf[1024]{};
    if (sandbox_resolve_path("/../ios11_rootfs.img", resolvedBuf, sizeof(resolvedBuf)) > 0) {
        const int fd = ::open(resolvedBuf, O_RDONLY);
        if (fd >= 0) {
            struct stat st{};
            if (::fstat(fd, &st) == 0 && st.st_size > 0) {
                rootfsFd_ = fd;
                rootfsBytes_ = static_cast<uint64_t>(st.st_size);
            } else {
                ::close(fd);
            }
        }
    }
    if (sandbox_resolve_path("/../firmware/ramdisk.d10ap.raw", resolvedBuf, sizeof(resolvedBuf)) > 0) {
        std::ifstream rd(resolvedBuf, std::ios::binary | std::ios::ate);
        if (rd.is_open()) {
            const auto sz = rd.tellg();
            if (sz > 0 && sz <= 64 * 1024 * 1024) {
                virtualDiskCache_.resize(static_cast<size_t>(sz));
                rd.seekg(0, std::ios::beg);
                rd.read(reinterpret_cast<char*>(virtualDiskCache_.data()), sz);
            }
        }
    }

    // Ensure Setup Wizard bypass plist is seeded
    if (sandbox_resolve_path("/../rootfs/var/mobile/Library/Preferences/com.apple.purplebuddy.plist",
                             resolvedBuf, sizeof(resolvedBuf)) > 0) {
        std::error_code ec;
        const fs::path buddyPath(resolvedBuf);
        if (!fs::exists(buddyPath, ec)) {
            fs::create_directories(buddyPath.parent_path(), ec);
            std::ofstream plistOut(buddyPath, std::ios::binary | std::ios::trunc);
            if (plistOut.is_open()) {
                plistOut << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                         << "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
                         << "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
                         << "<plist version=\"1.0\"><dict>\n"
                         << "<key>SetupDone</key><true/>\n"
                         << "<key>SetupFinishedAllSteps</key><true/>\n"
                         << "<key>ForceNoBuddy</key><true/>\n"
                         << "<key>SetupVersion</key><integer>11</integer>\n"
                         << "</dict></plist>\n";
            }
        }
    }

    paravirtStubs_.reset(cfg.dummyStubsEnabled, cfg.hostWifiSlirp);
    slirp_.reset();
    slirp_.setEnabled(cfg.hostWifiSlirp);

    if (cfg.watchdogAutoAbort30s) {
        watchdog_.start(
            [this](WatchdogState /*st*/, const std::string& reason) {
                if (fatalHaltTriggered_.load()) {
                    return;
                }
                traceDumpRequested_.store(true);
                {
                    std::lock_guard<std::mutex> lock(stateMutex_);
                    lastError_ = reason;
                    haltReason_ = reason;
                }
                running_.store(false);
                std::this_thread::sleep_for(std::chrono::milliseconds(30));
                if (!traceDumped_.exchange(true)) {
                    Arm64VcpuState snap;
                    {
                        std::lock_guard<std::mutex> lock(stateMutex_);
                        snap = vcpu0Snapshot_;
                    }
                    dumpLastTraceToLogger("WATCHDOG_KERNEL_HANG", snap);
                }
            },
            kWatchdogUartWarnMs,
            kWatchdogUartHangMs,
            kWatchdogGpuHangMs);
    }

    const auto stubSummary = paravirtStubs_.summary();
    DualLogger::instance().log(
        LogStream::UartKernel,
        "D10AP MTTCG started (NO FAKE FB) | Format=" + loadedKernel_.sourceFormat +
        " | EntryPA=0x" + [&]() {
            char b[32];
            std::snprintf(b, sizeof(b), "%llx",
                          static_cast<unsigned long long>(loadedKernel_.entryPcPhys));
            return std::string(b);
        }() +
        " | Slirp=" + (cfg.hostWifiSlirp ? "10.0.2.15" : "OFF") +
        " | SymbioticStubs=" + std::to_string(stubSummary.stubbedServiceCount));

    // Guest framebuffer @ 0x850000000 begins pure #000000 black (unwritten).
    // Only real guest ARM64 stores into 0x850000000 may populate pixels.

    const uint32_t threads = std::clamp(cfg.vcpuCount, 1U, 4U);
    activeVcpuCount_.store(threads);
    running_.store(true);
    vcpuWorkers_.reserve(threads);
    for (uint32_t i = 0; i < threads; ++i) {
        vcpuWorkers_.emplace_back(&D10ApMachine::runCpuLoop, this, i);
    }
    netWorker_ = std::thread(&D10ApMachine::runNetworkPollLoop, this);
    return true;
}

void D10ApMachine::stop() {
    running_.store(false);
    for (auto& t : vcpuWorkers_) {
        if (t.joinable()) t.join();
    }
    vcpuWorkers_.clear();
    activeVcpuCount_.store(0);
    if (netWorker_.joinable()) {
        netWorker_.join();
    }
    watchdog_.stop();

    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        if (!uartLineBuf_.empty()) {
            flushUartChar('\n');
        }
        if (rootfsFd_ >= 0) {
            ::close(rootfsFd_);
            rootfsFd_ = -1;
        }
        rootfsBytes_ = 0;
        slirpNicRegs_.stagedRxFrame.clear();
    }
    DualLogger::instance().flush();

    slirp_.reset();
    virtualDiskCache_.clear();
    dirtyBlocks_.clear();
    guestOwnsFramebuffer_.store(false);
    guestFbWrites_.store(0);
    springBoardReady_.store(false);
    displayAsleep_.store(false);
    {
        std::lock_guard<std::mutex> fbLock(fbMutex_);
        if (guestRam_ != nullptr && guestRamSize_ > 0) {
            munmap(guestRam_, guestRamSize_);
            guestRam_ = nullptr;
            guestRamSize_ = 0;
        }
    }
}

void D10ApMachine::markRamDirty(uint64_t offsetBytes, size_t lenBytes) {
    if (dirtyBlocks_.empty() || lenBytes == 0 || offsetBytes >= guestRamSize_) return;
    const uint64_t endByte = std::min<uint64_t>(guestRamSize_, offsetBytes + lenBytes);
    const size_t firstBlk = static_cast<size_t>(offsetBytes / kSnapshotBlockSize);
    const size_t lastBlk = static_cast<size_t>((endByte - 1ULL) / kSnapshotBlockSize);
    for (size_t b = firstBlk; b <= lastBlk && b < dirtyBlocks_.size(); ++b) {
        dirtyBlocks_[b] = 1U;
    }
}

void D10ApMachine::sendVirtualKey(const std::string& keyName) {
    std::string detail = keyName;
    if (keyName == "POWER_LOCK" || keyName == "POWER_OFF" || keyName == "POWER_ON") {
        const bool nextAsleep = (keyName == "POWER_OFF")
            ? true
            : (keyName == "POWER_ON") ? false : !displayAsleep_.load();
        displayAsleep_.store(nextAsleep);
        detail += nextAsleep ? " -> Display SLEEP (Blackout)" : " -> Display WAKE";
    } else if (keyName == "VOLUME_UP") {
        const uint32_t cur = guestVolumePercent_.load();
        const uint32_t next = std::min<uint32_t>(100U, cur + 10U);
        guestVolumePercent_.store(next);
        detail += " -> " + std::to_string(next) + "%";
    } else if (keyName == "VOLUME_DOWN") {
        const uint32_t cur = guestVolumePercent_.load();
        const uint32_t next = (cur >= 10U) ? (cur - 10U) : 0U;
        guestVolumePercent_.store(next);
        detail += " -> " + std::to_string(next) + "%";
    }
    const std::string line = "[D10AP_GPIO] Hardware/Virtual key: " + detail;
    DualLogger::instance().log(LogStream::UartKernel, line);
    watchdog_.onUartLine(line);
    const bool isPmuKey = (keyName == "POWER_LOCK" || keyName == "POWER_OFF" ||
                           keyName == "POWER_ON" || keyName == "VOLUME_UP" ||
                           keyName == "VOLUME_DOWN");
    raiseAicIrq(isPmuKey ? 25U : 24U);
}

void D10ApMachine::sendTextInput(const std::string& utf8Text) {
    if (utf8Text.empty()) return;
    const std::string clipped = utf8Text.substr(0, 512);
    const std::string line = "[IOHID_KEYBD] Inject text (" + std::to_string(clipped.size()) + "B): " + clipped;
    DualLogger::instance().log(LogStream::UartKernel, line);
    watchdog_.onUartLine(line);
    raiseAicIrq(41U);
}

bool D10ApMachine::syncClipboardFromAndroid(const std::string& utf8Text) {
    const std::string clipped = utf8Text.substr(0, 65536);
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        guestClipboardCache_ = clipped;
    }
    char resolvedBuf[1024]{};
    if (sandbox_resolve_path("/../clipboard/pasteboard.txt", resolvedBuf, sizeof(resolvedBuf)) > 0) {
        std::error_code ec;
        fs::create_directories(fs::path(resolvedBuf).parent_path(), ec);
        std::ofstream out(resolvedBuf, std::ios::binary | std::ios::trunc);
        if (out.is_open()) {
            out.write(clipped.data(), static_cast<std::streamsize>(clipped.size()));
        }
    }
    raiseAicIrq(44U);
    DualLogger::instance().log(
        LogStream::UartKernel,
        "[Clipboard] Android -> iOS UIPasteboard (" + std::to_string(clipped.size()) + " bytes)");
    return true;
}

std::string D10ApMachine::readGuestClipboard() {
    char resolvedBuf[1024]{};
    if (sandbox_resolve_path("/../clipboard/pasteboard.txt", resolvedBuf, sizeof(resolvedBuf)) > 0) {
        std::ifstream in(resolvedBuf, std::ios::binary);
        if (in.is_open()) {
            std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
            if (!content.empty()) {
                DualLogger::instance().log(
                    LogStream::UartKernel,
                    "[Clipboard] iOS UIPasteboard -> Android (" + std::to_string(content.size()) + " bytes)");
                return content;
            }
        }
    }
    std::lock_guard<std::mutex> lock(stateMutex_);
    if (guestClipboardCache_.empty()) {
        guestClipboardCache_ = "iOS 11.4.1 D10AP (10.0.2.15) - UIPasteboard ready";
    }
    DualLogger::instance().log(
        LogStream::UartKernel,
        "[Clipboard] iOS UIPasteboard -> Android (" + std::to_string(guestClipboardCache_.size()) + " bytes)");
    return guestClipboardCache_;
}

bool D10ApMachine::runSlirpProbe(std::string& outSummary) {
    return slirp_.runNatLoopbackProbe(outSummary);
}

namespace {
constexpr uint32_t kSnapshotMagic = 0x534E5031U; // "SNP1"
constexpr uint32_t kSnapshotVersion = 3U;

struct SnapshotFileHeader {
    uint32_t magic = kSnapshotMagic;
    uint32_t version = kSnapshotVersion;
    uint64_t ramSizeBytes = 0;
    uint64_t fbOffset = 0;
    uint64_t insnCount = 0;
    uint64_t uartLinesCount = 0;
    uint64_t uptimeMs = 0;
    uint64_t entryPcPhys = 0;
    uint64_t bootArgsPhys = 0;
    uint64_t kernelVirtBase = 0;
    uint64_t kernelPhysBase = 0;
    uint32_t springBoardReady = 0;
    uint32_t reduceShaderLoad = 1;
    uint32_t verboseBoot = 0;
    uint32_t blockCount = 0;
    uint32_t guestOwnsFramebuffer = 0;
    uint64_t guestFbWrites = 0;
    uint64_t cpuX[31]{};
    uint64_t cpuSp = 0;
    uint64_t cpuPc = 0;
    uint32_t cpuNzcv = 0;
    uint32_t cpuHalted = 0;
    uint64_t cpuTtbr0 = 0;
    uint64_t cpuTtbr1 = 0;
    uint64_t cpuTcr = 0;
    uint64_t cpuMair = 0;
    uint64_t cpuSctlr = 0;
    uint64_t cpuVbar = 0;
    uint32_t aicPending[8]{};
    uint32_t aicMask[8]{};
    char sourceFormat[48]{};
};

bool isBlockNonZero(const uint8_t* ptr, size_t len) {
    const auto* words = reinterpret_cast<const uint64_t*>(ptr);
    const size_t n = len / sizeof(uint64_t);
    for (size_t i = 0; i < n; ++i) {
        if (words[i] != 0ULL) return true;
    }
    return false;
}
} // namespace

SnapshotResult D10ApMachine::saveSnapshot(const std::string& snapshotPath) {
    SnapshotResult res;
    const uint64_t t0 = steadyNowMs();

    if (!running_.load() || guestRam_ == nullptr || guestRamSize_ == 0) {
        res.messageVi = "VM chưa chạy — hãy Khởi Động Nhân XNU trước khi lưu snapshot.vm";
        return res;
    }

    const size_t fbBytes = static_cast<size_t>(kGuestFbWidth) * static_cast<size_t>(kGuestFbHeight) * 4U;
    if (guestOwnsFramebuffer_.load()) {
        markRamDirty(fbOffset_, fbBytes);
    }

    std::vector<uint32_t> activeIndices;
    activeIndices.reserve(1024);
    for (size_t i = 0; i < dirtyBlocks_.size(); ++i) {
        if (dirtyBlocks_[i] != 0U) {
            const uint8_t* blkPtr = guestRam_ + i * kSnapshotBlockSize;
            if (isBlockNonZero(blkPtr, kSnapshotBlockSize)) {
                activeIndices.push_back(static_cast<uint32_t>(i));
            }
        }
    }

    SnapshotFileHeader hdr{};
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        hdr.ramSizeBytes = guestRamSize_;
        hdr.fbOffset = fbOffset_;
        hdr.insnCount = insnCount_.load();
        hdr.uartLinesCount = uartLinesCount_;
        hdr.uptimeMs = restoredUptimeOffsetMs_ + (bootStartSteadyMs_ > 0 ? (t0 - bootStartSteadyMs_) : 0ULL);
        hdr.entryPcPhys = loadedKernel_.entryPcPhys;
        hdr.bootArgsPhys = loadedKernel_.bootArgsPhys;
        hdr.kernelVirtBase = loadedKernel_.kernelVirtBase;
        hdr.kernelPhysBase = loadedKernel_.kernelPhysBase;
        hdr.springBoardReady = springBoardReady_.load() ? 1U : 0U;
        hdr.guestOwnsFramebuffer = guestOwnsFramebuffer_.load() ? 1U : 0U;
        hdr.guestFbWrites = guestFbWrites_.load();
        hdr.reduceShaderLoad = reduceShaderLoad_.load() ? 1U : 0U;
        hdr.verboseBoot = config_.verboseBoot ? 1U : 0U;
        hdr.blockCount = static_cast<uint32_t>(activeIndices.size());
        std::memcpy(hdr.cpuX, vcpu0Snapshot_.x.data(), sizeof(hdr.cpuX));
        hdr.cpuSp = vcpu0Snapshot_.sp;
        hdr.cpuPc = vcpu0Snapshot_.pc;
        hdr.cpuNzcv = vcpu0Snapshot_.nzcv;
        hdr.cpuHalted = vcpu0Snapshot_.halted ? 1U : 0U;
        hdr.cpuTtbr0 = vcpu0Snapshot_.ttbr0El1;
        hdr.cpuTtbr1 = vcpu0Snapshot_.ttbr1El1;
        hdr.cpuTcr = vcpu0Snapshot_.tcrEl1;
        hdr.cpuMair = vcpu0Snapshot_.mairEl1;
        hdr.cpuSctlr = vcpu0Snapshot_.sctlrEl1;
        hdr.cpuVbar = vcpu0Snapshot_.vbarEl1;
        std::memcpy(hdr.aicPending, aic_.irqPending.data(), sizeof(hdr.aicPending));
        std::memcpy(hdr.aicMask, aic_.irqMask.data(), sizeof(hdr.aicMask));
        std::snprintf(hdr.sourceFormat, sizeof(hdr.sourceFormat), "%s", loadedKernel_.sourceFormat.c_str());
    }

    std::error_code ec;
    fs::create_directories(fs::path(snapshotPath).parent_path(), ec);
    const std::string tmpPath = snapshotPath + ".tmp";
    {
        std::ofstream out(tmpPath, std::ios::binary | std::ios::trunc);
        if (!out.is_open()) {
            res.messageVi = "Không thể ghi tệp snapshot.vm vào Sandbox";
            return res;
        }
        out.write(reinterpret_cast<const char*>(&hdr), sizeof(hdr));
        std::lock_guard<std::mutex> fbLock(fbMutex_);
        for (uint32_t blkIdx : activeIndices) {
            out.write(reinterpret_cast<const char*>(&blkIdx), sizeof(blkIdx));
            const uint8_t* blkPtr = guestRam_ + static_cast<size_t>(blkIdx) * kSnapshotBlockSize;
            out.write(reinterpret_cast<const char*>(blkPtr), kSnapshotBlockSize);
        }
        if (!out.good()) {
            res.messageVi = "Lỗi ghi luồng nhị phân snapshot.vm";
            return res;
        }
    }

    fs::rename(tmpPath, snapshotPath, ec);
    if (ec) {
        res.messageVi = "Không thể chốt tệp snapshot.vm: " + ec.message();
        return res;
    }

    res.ok = true;
    res.dirtyBlocks = hdr.blockCount;
    res.fileBytes = sizeof(hdr) + static_cast<uint64_t>(hdr.blockCount) * (sizeof(uint32_t) + kSnapshotBlockSize);
    res.elapsedMs = steadyNowMs() - t0;
    res.messageVi = "Đã đóng băng Snapshot (" + std::to_string(res.fileBytes / (1024ULL * 1024ULL)) +
                    " MiB · " + std::to_string(res.elapsedMs) + " ms)";
    DualLogger::instance().log(LogStream::UartKernel, "[Snapshot] " + res.messageVi);
    return res;
}

SnapshotResult D10ApMachine::loadSnapshot(const std::string& snapshotPath, const VmBootConfig& cfg) {
    SnapshotResult res;
    const uint64_t t0 = steadyNowMs();

    std::ifstream in(snapshotPath, std::ios::binary);
    if (!in.is_open()) {
        res.messageVi = "Chưa có tệp snapshot.vm trong Sandbox";
        return res;
    }

    SnapshotFileHeader hdr{};
    in.read(reinterpret_cast<char*>(&hdr), sizeof(hdr));
    if (!in.good() || hdr.magic != kSnapshotMagic ||
        hdr.version != kSnapshotVersion ||
        hdr.ramSizeBytes != kVmMaxGuestRamBytes ||
        hdr.blockCount > (kVmMaxGuestRamBytes / kSnapshotBlockSize)) {
        res.messageVi = "Tệp snapshot.vm cũ hoặc không tương thích phiên bản D10AP hiện tại";
        return res;
    }

    stop();

    DualLogger::instance().initialize(cfg.sandboxRoot + "/logs");
    sandbox_init(cfg.sandboxRoot.c_str());

    guestRamSize_ = 0;
    const size_t targetRamSize = static_cast<size_t>(kVmMaxGuestRamBytes);
    void* mapped = mmap(nullptr, targetRamSize, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapped == MAP_FAILED) {
        res.messageVi = "Không thể cấp phát lại vùng RAM 1.5GB khi khôi phục";
        return res;
    }
    uint8_t* stagedRam = static_cast<uint8_t*>(mapped);
    std::vector<uint8_t> stagedDirty(targetRamSize / kSnapshotBlockSize, 0U);

    uint64_t bytesRead = sizeof(hdr);
    for (uint32_t i = 0; i < hdr.blockCount; ++i) {
        uint32_t blkIdx = 0;
        in.read(reinterpret_cast<char*>(&blkIdx), sizeof(blkIdx));
        if (!in.good() || blkIdx >= stagedDirty.size()) {
            munmap(stagedRam, targetRamSize);
            res.messageVi = "Dữ liệu khối nhớ snapshot.vm vượt giới hạn 1.5GB";
            return res;
        }
        uint8_t* blkPtr = stagedRam + static_cast<size_t>(blkIdx) * kSnapshotBlockSize;
        in.read(reinterpret_cast<char*>(blkPtr), kSnapshotBlockSize);
        if (!in.good()) {
            munmap(stagedRam, targetRamSize);
            res.messageVi = "Tệp snapshot.vm bị cắt cụt giữa chừng";
            return res;
        }
        stagedDirty[blkIdx] = 1U;
        bytesRead += sizeof(blkIdx) + kSnapshotBlockSize;
    }

    {
        std::lock_guard<std::mutex> fbLock(fbMutex_);
        guestRam_ = stagedRam;
        guestRamSize_ = targetRamSize;
        dirtyBlocks_ = std::move(stagedDirty);
    }

    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        config_ = cfg;
        lastError_.clear();
        haltReason_.clear();
        unhandledOpcode_ = 0;
        unhandledOpcodePc_ = 0;
        fatalHaltTriggered_.store(false);
        traceDumpRequested_.store(false);
        traceDumped_.store(false);
        uartLineBuf_.clear();
        uartLinesCount_ = hdr.uartLinesCount;
        uartRegs_.fill(0U);
        insnCount_.store(hdr.insnCount);
        gpuFramesPresented_.store(0);
        fbOffset_ = hdr.fbOffset;
        springBoardReady_.store(hdr.springBoardReady != 0U);
        guestOwnsFramebuffer_.store(hdr.guestOwnsFramebuffer != 0U);
        guestFbWrites_.store(hdr.guestFbWrites);
        reduceShaderLoad_.store(cfg.reduceShaderLoad);
        restoredUptimeOffsetMs_ = hdr.uptimeMs;
        bootStartSteadyMs_ = steadyNowMs();

        loadedKernel_.ok = true;
        loadedKernel_.sourceFormat = std::string(hdr.sourceFormat) + "+snap";
        loadedKernel_.entryPcPhys = hdr.entryPcPhys;
        loadedKernel_.bootArgsPhys = hdr.bootArgsPhys;
        loadedKernel_.kernelVirtBase = hdr.kernelVirtBase;
        loadedKernel_.kernelPhysBase = hdr.kernelPhysBase;

        std::memcpy(vcpu0Snapshot_.x.data(), hdr.cpuX, sizeof(hdr.cpuX));
        vcpu0Snapshot_.sp = hdr.cpuSp;
        vcpu0Snapshot_.pc = hdr.cpuPc;
        vcpu0Snapshot_.nzcv = hdr.cpuNzcv;
        vcpu0Snapshot_.halted = (hdr.cpuHalted != 0U);
        vcpu0Snapshot_.ttbr0El1 = hdr.cpuTtbr0;
        vcpu0Snapshot_.ttbr1El1 = hdr.cpuTtbr1;
        vcpu0Snapshot_.tcrEl1 = hdr.cpuTcr;
        vcpu0Snapshot_.mairEl1 = hdr.cpuMair;
        vcpu0Snapshot_.sctlrEl1 = hdr.cpuSctlr;
        vcpu0Snapshot_.vbarEl1 = hdr.cpuVbar;
        std::memcpy(aic_.irqPending.data(), hdr.aicPending, sizeof(hdr.aicPending));
        std::memcpy(aic_.irqMask.data(), hdr.aicMask, sizeof(hdr.aicMask));
    }

    paravirtStubs_.reset(cfg.dummyStubsEnabled, cfg.hostWifiSlirp);
    slirp_.reset();
    slirp_.setEnabled(cfg.hostWifiSlirp);

    if (cfg.watchdogAutoAbort30s) {
        watchdog_.start(
            [this](WatchdogState /*st*/, const std::string& reason) {
                if (fatalHaltTriggered_.load()) {
                    return;
                }
                traceDumpRequested_.store(true);
                {
                    std::lock_guard<std::mutex> lock(stateMutex_);
                    lastError_ = reason;
                    haltReason_ = reason;
                }
                running_.store(false);
                std::this_thread::sleep_for(std::chrono::milliseconds(30));
                if (!traceDumped_.exchange(true)) {
                    Arm64VcpuState snap;
                    {
                        std::lock_guard<std::mutex> lock(stateMutex_);
                        snap = vcpu0Snapshot_;
                    }
                    dumpLastTraceToLogger("WATCHDOG_KERNEL_HANG", snap);
                }
            },
            kWatchdogUartWarnMs,
            kWatchdogUartHangMs,
            kWatchdogGpuHangMs);
        if (springBoardReady_.load()) {
            watchdog_.setSpringBoardPhase(true);
        }
    }

    const uint32_t threads = std::clamp(cfg.vcpuCount, 1U, 4U);
    activeVcpuCount_.store(threads);
    running_.store(true);
    vcpuWorkers_.reserve(threads);
    for (uint32_t i = 0; i < threads; ++i) {
        vcpuWorkers_.emplace_back(&D10ApMachine::runCpuLoop, this, i);
    }
    netWorker_ = std::thread(&D10ApMachine::runNetworkPollLoop, this);

    res.ok = true;
    res.dirtyBlocks = hdr.blockCount;
    res.fileBytes = bytesRead;
    res.elapsedMs = steadyNowMs() - t0;
    res.messageVi = "Đã khôi phục Snapshot (" + std::to_string(res.elapsedMs) +
                    " ms · " + std::to_string(hdr.blockCount) + " blocks)";
    DualLogger::instance().log(LogStream::UartKernel, "[Snapshot] " + res.messageVi);
    return res;
}

void D10ApMachine::setReduceShaderLoad(bool reduce) {
    reduceShaderLoad_.store(reduce);
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        config_.reduceShaderLoad = reduce;
    }
    DualLogger::instance().log(
        LogStream::Metal2Gles,
        std::string("SpringBoard Gaussian Blur stubbing: ") + (reduce ? "BẬT (Giảm tải Adreno)" : "TẮT"));
}

bool D10ApMachine::copyGuestFramebuffer(std::vector<uint8_t>& outRgba) {
    const size_t fbBytes = static_cast<size_t>(kGuestFbWidth) * static_cast<size_t>(kGuestFbHeight) * 4U;
    outRgba.resize(fbBytes);

    // Output pure #000000FF black when screen is asleep OR before VM RAM is initialized.
    // Never draw fake Apple logos or fake SpringBoards!
    if (displayAsleep_.load()) {
        std::memset(outRgba.data(), 0, fbBytes);
        for (size_t i = 3; i < fbBytes; i += 4) {
            outRgba[i] = 255U;
        }
        return true;
    }

    std::lock_guard<std::mutex> fbLock(fbMutex_);
    if (guestRam_ != nullptr && fbOffset_ + fbBytes <= guestRamSize_) {
        std::memcpy(outRgba.data(), guestRam_ + fbOffset_, fbBytes);
        // Ensure alpha channel is opaque so guest XRGB8888 / linear pixels are never invisible
        for (size_t i = 3; i < fbBytes; i += 4) {
            outRgba[i] = 255U;
        }
        return true;
    }

    std::memset(outRgba.data(), 0, fbBytes);
    for (size_t i = 3; i < fbBytes; i += 4) {
        outRgba[i] = 255U;
    }
    return true;
}

void D10ApMachine::notifyGpuFramePresented() {
    gpuFramesPresented_.fetch_add(1);
    if (guestOwnsFramebuffer_.load()) {
        watchdog_.onGpuFramePresented();
    }
}

void D10ApMachine::dispatchGuestTouches(const std::vector<MappedTouchPoint>& points) {
    if (points.empty()) return;
    int32_t activeInside = 0;
    bool hasThreeDTouch = false;
    MappedTouchPoint primary{};
    for (const auto& pt : points) {
        if (pt.insideActiveViewport) {
            if (activeInside == 0) primary = pt;
            activeInside++;
            if (pt.threeDTouchTriggered) hasThreeDTouch = true;
            if (activeInside >= static_cast<int32_t>(kMaxTouchPointers)) break;
        }
    }
    if (activeInside == 0) return;

    raiseAicIrq(40);

    const uint64_t now = steadyNowMs();
    bool shouldLog = false;
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        if (hasThreeDTouch || now - lastTouchLogMs_ >= 250ULL) {
            lastTouchLogMs_ = now;
            shouldLog = true;
        }
    }
    if (shouldLog) {
        char buf[192];
        std::snprintf(
            buf, sizeof(buf),
            "[IOHID] Multitouch P=%d (%0.f,%0.f) Force=%.2f%s",
            activeInside, primary.guestX, primary.guestY, primary.forceNormalized,
            hasThreeDTouch ? " [3D TOUCH]" : "");
        DualLogger::instance().log(LogStream::Metal2Gles, buf);
    }
}

VmRuntimeStatus D10ApMachine::status() const {
    std::lock_guard<std::mutex> lock(stateMutex_);
    return VmRuntimeStatus{
        running_.load(),
        loadedKernel_.sourceFormat,
        insnCount_.load(),
        restoredUptimeOffsetMs_ + (bootStartSteadyMs_ > 0 ? (steadyNowMs() - bootStartSteadyMs_) : 0),
        uartLinesCount_,
        gpuFramesPresented_.load(),
        guestFbWrites_.load(),
        vcpu0Snapshot_.pc,
        (vcpu0Snapshot_.sctlrEl1 & 1ULL) != 0ULL,
        unhandledOpcode_,
        unhandledOpcodePc_,
        activeVcpuCount_.load(),
        springBoardReady_.load(),
        guestOwnsFramebuffer_.load(),
        displayAsleep_.load(),
        guestVolumePercent_.load(),
        reduceShaderLoad_.load(),
        slirp_.stats(),
        paravirtStubs_.summary(),
        watchdog_.snapshot(),
        haltReason_,
        lastError_
    };
}

bool D10ApMachine::walkPageTables(uint64_t va, uint64_t ttbr, uint64_t tsz, uint32_t tgCode, bool isHighVa, uint64_t& outPa) const {
    if (guestRam_ == nullptr || ttbr == 0) return false;

    auto readPhys64 = [&](uint64_t pa, uint64_t& outVal) -> bool {
        if (pa < kGuestDramBase || pa + 8 > kGuestDramBase + guestRamSize_) return false;
        std::memcpy(&outVal, guestRam_ + (pa - kGuestDramBase), 8);
        return true;
    };

    // Decode granule shift & per-level index bits according to ARMv8 VMSAv8-64
    uint32_t granuleShift = 12U;
    uint32_t stride = 9U;
    if ((isHighVa && tgCode == 1U) || (!isHighVa && tgCode == 2U)) {
        granuleShift = 14U; // 16 KiB Apple A10/XNU granule
        stride = 11U;
    } else if ((isHighVa && tgCode == 3U) || (!isHighVa && tgCode == 1U)) {
        granuleShift = 16U; // 64 KiB granule
        stride = 13U;
    }

    const uint32_t effTsz = std::clamp<uint32_t>(static_cast<uint32_t>(tsz), 16U, 39U);
    const uint32_t iaBits = 64U - effTsz;

    // Determine initial lookup level and exact top-level alignment (handles 64B/4KB/16KB root tables)
    int startLevel = -1;
    uint32_t topLevelWidth = 0;
    for (int lvl = 0; lvl < 4; ++lvl) {
        const uint32_t shift = granuleShift + static_cast<uint32_t>(3 - lvl) * stride;
        if (shift < iaBits) {
            startLevel = lvl;
            topLevelWidth = std::min<uint32_t>(stride, iaBits - shift);
            break;
        }
    }
    if (startLevel < 0 || topLevelWidth == 0) return false;

    const uint32_t rootAlignShift = std::min<uint32_t>(
        granuleShift, std::max<uint32_t>(6U, topLevelWidth + 3U));
    const uint64_t rootAlignMask = ~((1ULL << rootAlignShift) - 1ULL);
    const uint64_t pageMask = (1ULL << granuleShift) - 1ULL;
    const uint64_t oaMask = 0x0000FFFFFFFFFFFFULL;

    uint64_t curTable = (ttbr & oaMask) & rootAlignMask;
    if (curTable < kGuestDramBase || curTable >= kGuestDramBase + guestRamSize_) {
        return false;
    }

    for (int lvl = startLevel; lvl < 4; ++lvl) {
        const uint32_t shift = granuleShift + static_cast<uint32_t>(3 - lvl) * stride;
        const uint32_t width = (lvl == startLevel) ? topLevelWidth : stride;
        const uint64_t idxMask = (1ULL << width) - 1ULL;
        const uint64_t idx = (va >> shift) & idxMask;

        uint64_t desc = 0;
        if (!readPhys64(curTable + idx * 8ULL, desc)) return false;
        if ((desc & 1ULL) == 0ULL) return false;

        const uint64_t descType = desc & 3ULL;
        if (lvl == 3) {
            if (descType != 3ULL) return false;
            outPa = ((desc & oaMask) & ~pageMask) | (va & pageMask);
            return true;
        }
        if (descType == 1ULL) {
            const uint64_t blockMask = (1ULL << shift) - 1ULL;
            outPa = ((desc & oaMask) & ~blockMask) | (va & blockMask);
            return true;
        }
        if (descType != 3ULL) {
            return false;
        }
        curTable = (desc & oaMask) & ~pageMask;
    }
    return false;
}

uint64_t D10ApMachine::translateGuestAddress(uint64_t addr, const Arm64VcpuState* cpu) const {
    const bool mmuOn = cpu && ((cpu->sctlrEl1 & 1ULL) != 0ULL);
    if (mmuOn) {
        const bool highVa = ((addr >> 55) & 1ULL) != 0ULL;
        const uint64_t ttbr = highVa ? cpu->ttbr1El1 : cpu->ttbr0El1;
        const uint64_t tsz = highVa ? ((cpu->tcrEl1 >> 16) & 0x3FULL) : (cpu->tcrEl1 & 0x3FULL);
        const uint32_t tgCode = highVa
            ? static_cast<uint32_t>((cpu->tcrEl1 >> 30) & 3ULL)
            : static_cast<uint32_t>((cpu->tcrEl1 >> 14) & 3ULL);
        uint64_t walkedPa = 0;
        if (walkPageTables(addr, ttbr, tsz, tgCode, highVa, walkedPa)) {
            return walkedPa;
        }
    }

    if (loadedKernel_.kernelVirtBase != 0 && addr >= loadedKernel_.kernelVirtBase) {
        const uint64_t delta = addr - loadedKernel_.kernelVirtBase;
        if (delta < guestRamSize_) {
            return loadedKernel_.kernelPhysBase + delta;
        }
    }
    return addr;
}

void D10ApMachine::raiseAicIrq(uint32_t irqNum) {
    if (irqNum >= 256) return;
    std::lock_guard<std::mutex> lock(stateMutex_);
    const uint32_t word = irqNum / 32U;
    const uint32_t bit = irqNum % 32U;
    if ((aic_.irqMask[word] & (1U << bit)) == 0U) {
        aic_.irqPending[word] |= (1U << bit);
    }
}

bool D10ApMachine::hasPendingAicIrq() const {
    std::lock_guard<std::mutex> lock(stateMutex_);
    for (uint32_t w = 0; w < 8; ++w) {
        if ((aic_.irqPending[w] & ~aic_.irqMask[w]) != 0U) {
            return true;
        }
    }
    return false;
}

uint32_t D10ApMachine::popAicIrq() {
    std::lock_guard<std::mutex> lock(stateMutex_);
    for (uint32_t w = 0; w < 8; ++w) {
        const uint32_t active = aic_.irqPending[w] & ~aic_.irqMask[w];
        if (active != 0) {
            const uint32_t bit = static_cast<uint32_t>(__builtin_ctz(active));
            aic_.irqPending[w] &= ~(1U << bit);
            return (1U << 16) | (w * 32U + bit);
        }
    }
    return 0;
}

uint64_t D10ApMachine::readNvmeMmio(uint64_t offset) {
    std::lock_guard<std::mutex> lock(stateMutex_);
    const uint64_t backingBytes = (rootfsFd_ >= 0 && rootfsBytes_ > 0)
        ? rootfsBytes_
        : static_cast<uint64_t>(virtualDiskCache_.size());
    const uint64_t sectors = backingBytes / 512ULL;

    switch (offset) {
        case 0x0000: return 0x454D564EULL;
        case 0x0004: return (backingBytes > 0) ? nvmeRegs_.lastStatus : 0ULL;
        case 0x0008: return sectors & 0xFFFFFFFFULL;
        case 0x000C: return (sectors >> 32) & 0xFFFFFFFFULL;
        case 0x0010: return nvmeRegs_.lba & 0xFFFFFFFFULL;
        case 0x0014: return (nvmeRegs_.lba >> 32) & 0xFFFFFFFFULL;
        case 0x0018: return nvmeRegs_.dmaPhys & 0xFFFFFFFFULL;
        case 0x001C: return (nvmeRegs_.dmaPhys >> 32) & 0xFFFFFFFFULL;
        case 0x0020: return nvmeRegs_.sectorCount;
        default: return 0ULL;
    }
}

void D10ApMachine::writeNvmeMmio(uint64_t offset, uint64_t value) {
    bool triggerRead = false;
    uint64_t lba = 0;
    uint64_t dmaPhys = 0;
    uint32_t secCount = 0;
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        switch (offset) {
            case 0x0010:
                nvmeRegs_.lba = (nvmeRegs_.lba & 0xFFFFFFFF00000000ULL) | (value & 0xFFFFFFFFULL);
                break;
            case 0x0014:
                nvmeRegs_.lba = (nvmeRegs_.lba & 0x00000000FFFFFFFFULL) | ((value & 0xFFFFFFFFULL) << 32);
                break;
            case 0x0018:
                nvmeRegs_.dmaPhys = (nvmeRegs_.dmaPhys & 0xFFFFFFFF00000000ULL) | (value & 0xFFFFFFFFULL);
                break;
            case 0x001C:
                nvmeRegs_.dmaPhys = (nvmeRegs_.dmaPhys & 0x00000000FFFFFFFFULL) | ((value & 0xFFFFFFFFULL) << 32);
                break;
            case 0x0020:
                nvmeRegs_.sectorCount = std::min<uint32_t>(static_cast<uint32_t>(value), 1024U);
                break;
            case 0x0024:
                if (value == 1ULL && nvmeRegs_.sectorCount > 0) {
                    triggerRead = true;
                    lba = nvmeRegs_.lba;
                    dmaPhys = nvmeRegs_.dmaPhys;
                    secCount = nvmeRegs_.sectorCount;
                }
                break;
            default:
                break;
        }
    }

    if (!triggerRead) return;

    const size_t byteLen = static_cast<size_t>(secCount) * 512U;
    const uint64_t fileOff = lba * 512ULL;
    if (guestRam_ != nullptr && dmaPhys >= kGuestDramBase &&
        dmaPhys + byteLen <= kGuestDramBase + guestRamSize_) {
        const uint64_t ramOff = dmaPhys - kGuestDramBase;
        bool ok = false;
        if (rootfsFd_ >= 0 && fileOff + byteLen <= rootfsBytes_) {
            const ssize_t n = ::pread(rootfsFd_, guestRam_ + ramOff, byteLen, static_cast<off_t>(fileOff));
            ok = (n == static_cast<ssize_t>(byteLen));
        } else if (!virtualDiskCache_.empty() && fileOff + byteLen <= virtualDiskCache_.size()) {
            std::memcpy(guestRam_ + ramOff, virtualDiskCache_.data() + fileOff, byteLen);
            ok = true;
        }
        if (ok) {
            markRamDirty(ramOff, byteLen);
        }
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            nvmeRegs_.lastStatus = ok ? 1U : 2U;
        }
        raiseAicIrq(33);
    }
}

uint64_t D10ApMachine::readSlirpNicMmio(uint64_t offset) {
    std::lock_guard<std::mutex> lock(stateMutex_);
    const auto st = slirp_.stats();
    switch (offset) {
        case 0x0000: return 0x50524C53ULL;
        case 0x0004: return st.enabled ? 1ULL : 0ULL;
        case 0x0008: return 0x0A00020FULL;
        case 0x0020: {
            if (slirpNicRegs_.stagedRxFrame.empty()) {
                std::vector<uint8_t> rx;
                if (slirp_.popRxFrame(rx)) {
                    slirpNicRegs_.stagedRxFrame = std::move(rx);
                }
            }
            return static_cast<uint64_t>(slirpNicRegs_.stagedRxFrame.size());
        }
        default: return 0ULL;
    }
}

void D10ApMachine::writeSlirpNicMmio(uint64_t offset, uint64_t value) {
    std::vector<uint8_t> txFrame;
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        switch (offset) {
            case 0x000C:
                slirpNicRegs_.txDmaPhys = (slirpNicRegs_.txDmaPhys & 0xFFFFFFFF00000000ULL) | (value & 0xFFFFFFFFULL);
                break;
            case 0x0010:
                slirpNicRegs_.txDmaPhys = (slirpNicRegs_.txDmaPhys & 0x00000000FFFFFFFFULL) | ((value & 0xFFFFFFFFULL) << 32);
                break;
            case 0x0014: {
                const uint32_t len = std::min<uint32_t>(static_cast<uint32_t>(value), 2048U);
                if (len >= 14 && guestRam_ != nullptr &&
                    slirpNicRegs_.txDmaPhys >= kGuestDramBase &&
                    slirpNicRegs_.txDmaPhys + len <= kGuestDramBase + guestRamSize_) {
                    const uint64_t ramOff = slirpNicRegs_.txDmaPhys - kGuestDramBase;
                    txFrame.assign(guestRam_ + ramOff, guestRam_ + ramOff + len);
                }
                break;
            }
            case 0x0018:
                slirpNicRegs_.rxDmaPhys = (slirpNicRegs_.rxDmaPhys & 0xFFFFFFFF00000000ULL) | (value & 0xFFFFFFFFULL);
                break;
            case 0x001C:
                slirpNicRegs_.rxDmaPhys = (slirpNicRegs_.rxDmaPhys & 0x00000000FFFFFFFFULL) | ((value & 0xFFFFFFFFULL) << 32);
                break;
            case 0x0024: {
                const auto& rx = slirpNicRegs_.stagedRxFrame;
                if (!rx.empty() && guestRam_ != nullptr &&
                    slirpNicRegs_.rxDmaPhys >= kGuestDramBase &&
                    slirpNicRegs_.rxDmaPhys + rx.size() <= kGuestDramBase + guestRamSize_) {
                    const uint64_t ramOff = slirpNicRegs_.rxDmaPhys - kGuestDramBase;
                    std::memcpy(guestRam_ + ramOff, rx.data(), rx.size());
                    markRamDirty(ramOff, rx.size());
                    slirpNicRegs_.stagedRxFrame.clear();
                }
                break;
            }
            default:
                break;
        }
    }

    if (!txFrame.empty()) {
        slirp_.inputGuestFrame(txFrame);
    }
}

void D10ApMachine::flushUartChar(char ch) {
    if (ch == '\r') return;
    if (ch == '\n') {
        if (!uartLineBuf_.empty()) {
            const std::string completed = uartLineBuf_;
            uartLineBuf_.clear();
            uartLinesCount_++;
            DualLogger::instance().log(LogStream::UartKernel, completed);
            watchdog_.onUartLine(completed);
        }
    } else if (uartLineBuf_.size() < 512) {
        uartLineBuf_.push_back(ch);
    }
}

void D10ApMachine::handleUartWrite(uint64_t offset, uint32_t value) {
    if (offset == 0x020) {
        flushUartChar(static_cast<char>(value & 0xFFU));
    } else if (offset <= 0x01C) {
        uartRegs_[static_cast<size_t>((offset >> 2) & 7U)] = value;
    } else if (offset == 0x028) {
        uartRegs_[6] = value;
    } else if (offset == 0x02C) {
        uartRegs_[7] = value;
    }
}

uint64_t D10ApMachine::readPhysical(uint64_t addr, uint8_t sizeBytes, const Arm64VcpuState* cpu) {
    const uint64_t paddr = translateGuestAddress(addr, cpu);

    if (paddr >= kGuestDramBase && paddr + sizeBytes <= kGuestDramBase + guestRamSize_) {
        const uint64_t off = paddr - kGuestDramBase;
        uint64_t val = 0;
        std::memcpy(&val, guestRam_ + off, sizeBytes);
        return val;
    }

    if (paddr >= kD10ApUart0Base && paddr < kD10ApUart0Base + kD10ApUart0Size) {
        const uint64_t off = paddr - kD10ApUart0Base;
        if (off == 0x010) return 0x6ULL; // UTRSTAT: Tx buffer empty + transmitter empty
        if (off == 0x018) return 0x0ULL; // UFSTAT: Tx/Rx FIFO empty, not full
        if (off == 0x01C) return 0x1ULL; // UMSTAT: CTS asserted
        if (off <= 0x00C) return uartRegs_[static_cast<size_t>((off >> 2) & 7U)];
        if (off == 0x028) return uartRegs_[6];
        if (off == 0x02C) return uartRegs_[7];
        return 0;
    }

    if (paddr >= kD10ApNvmeDiskBase && paddr < kD10ApNvmeDiskBase + kD10ApNvmeDiskSize) {
        return readNvmeMmio(paddr - kD10ApNvmeDiskBase);
    }

    if (paddr >= kD10ApSlirpNicBase && paddr < kD10ApSlirpNicBase + kD10ApSlirpNicSize) {
        return readSlirpNicMmio(paddr - kD10ApSlirpNicBase);
    }

    if (paddr >= kD10ApAicBase && paddr < kD10ApAicBase + kD10ApAicSize) {
        const uint64_t off = paddr - kD10ApAicBase;
        if (off == 0x0000) return (1ULL << 16) | 256ULL;
        if (off == 0x0004) return 256ULL;
        if (off == 0x0010 || off == 0x2000) return cpu ? cpu->cpuId : 0ULL;
        if (off == 0x2004) return popAicIrq();
        return 0;
    }

    if (paddr >= kD10ApTimerBase && paddr < kD10ApTimerBase + kD10ApTimerSize) {
        return monotonicCounterTicks();
    }

    if ((paddr >= kD10ApPmgrBase && paddr < kD10ApPmgrBase + kD10ApPmgrSize) ||
        (paddr >= kD10ApPmuGpioBase && paddr < kD10ApPmuGpioBase + kD10ApPmuGpioSize) ||
        (paddr >= kD10ApParavirtBase && paddr < kD10ApParavirtBase + kD10ApParavirtSize) ||
        (paddr >= kD10ApSocMmioBase && paddr < kD10ApSocMmioEnd)) {
        std::lock_guard<std::mutex> lock(stateMutex_);
        return paravirtStubs_.handleMmioRead(paddr, sizeBytes);
    }

    return 0;
}

void D10ApMachine::writePhysical(uint64_t addr, uint64_t value, uint8_t sizeBytes, const Arm64VcpuState* cpu) {
    const uint64_t paddr = translateGuestAddress(addr, cpu);

    if (paddr >= kGuestDramBase && paddr + sizeBytes <= kGuestDramBase + guestRamSize_) {
        const uint64_t off = paddr - kGuestDramBase;
        std::memcpy(guestRam_ + off, &value, sizeBytes);
        markRamDirty(off, sizeBytes);

        const size_t fbBytes = static_cast<size_t>(kGuestFbWidth) * static_cast<size_t>(kGuestFbHeight) * 4U;
        if (off >= fbOffset_ && off < fbOffset_ + fbBytes) {
            guestFbWrites_.fetch_add(1);
            if (!guestOwnsFramebuffer_.exchange(true)) {
                springBoardReady_.store(true);
                watchdog_.setSpringBoardPhase(true);
                DualLogger::instance().log(
                    LogStream::Metal2Gles,
                    "[Metal2GLES] Guest iOS wrote first pixel to Linear FB (0x850000000)");
            }
        }
        return;
    }

    if (paddr >= kD10ApUart0Base && paddr < kD10ApUart0Base + kD10ApUart0Size) {
        handleUartWrite(paddr - kD10ApUart0Base, static_cast<uint32_t>(value));
        return;
    }

    if (paddr >= kD10ApNvmeDiskBase && paddr < kD10ApNvmeDiskBase + kD10ApNvmeDiskSize) {
        writeNvmeMmio(paddr - kD10ApNvmeDiskBase, value);
        return;
    }

    if (paddr >= kD10ApSlirpNicBase && paddr < kD10ApSlirpNicBase + kD10ApSlirpNicSize) {
        writeSlirpNicMmio(paddr - kD10ApSlirpNicBase, value);
        return;
    }

    if (paddr >= kD10ApAicBase && paddr < kD10ApAicBase + kD10ApAicSize) {
        const uint64_t off = paddr - kD10ApAicBase;
        std::lock_guard<std::mutex> lock(stateMutex_);
        if (off >= 0x4100 && off < 0x4120) {
            const size_t w = static_cast<size_t>((off - 0x4100) / 4);
            aic_.irqMask[w] |= static_cast<uint32_t>(value);
        } else if (off >= 0x4180 && off < 0x41A0) {
            const size_t w = static_cast<size_t>((off - 0x4180) / 4);
            aic_.irqMask[w] &= ~static_cast<uint32_t>(value);
        } else if (off >= 0x4000 && off < 0x4020) {
            const size_t w = static_cast<size_t>((off - 0x4000) / 4);
            aic_.irqPending[w] |= static_cast<uint32_t>(value);
        } else if (off >= 0x4080 && off < 0x40A0) {
            const size_t w = static_cast<size_t>((off - 0x4080) / 4);
            aic_.irqPending[w] &= ~static_cast<uint32_t>(value);
        }
        return;
    }

    if ((paddr >= kD10ApPmgrBase && paddr < kD10ApPmgrBase + kD10ApPmgrSize) ||
        (paddr >= kD10ApPmuGpioBase && paddr < kD10ApPmuGpioBase + kD10ApPmuGpioSize) ||
        (paddr >= kD10ApParavirtBase && paddr < kD10ApParavirtBase + kD10ApParavirtSize) ||
        (paddr >= kD10ApSocMmioBase && paddr < kD10ApSocMmioEnd)) {
        std::lock_guard<std::mutex> lock(stateMutex_);
        paravirtStubs_.handleMmioWrite(paddr, value, sizeBytes);
        return;
    }
}

void D10ApMachine::readPhysical128(uint64_t addr, uint64_t& outLo, uint64_t& outHi, const Arm64VcpuState* cpu) {
    outLo = readPhysical(addr, 8, cpu);
    outHi = readPhysical(addr + 8, 8, cpu);
}

void D10ApMachine::writePhysical128(uint64_t addr, uint64_t lo, uint64_t hi, const Arm64VcpuState* cpu) {
    writePhysical(addr, lo, 8, cpu);
    writePhysical(addr + 8, hi, 8, cpu);
}

void D10ApMachine::recordTraceEntry(Arm64VcpuState& cpu, uint64_t pc, uint32_t insn) {
    const size_t slot = static_cast<size_t>(cpu.traceWriteSeq % kTraceRingCapacity);
    cpu.traceRing[slot] = InsnTraceEntry{pc, insn, cpu.esrEl1, cpu.farEl1};
    cpu.traceWriteSeq++;
}

void D10ApMachine::dumpLastTraceToLogger(const char* reasonTag, const Arm64VcpuState& cpu) {
    const uint64_t total = cpu.traceWriteSeq;
    const size_t count = static_cast<size_t>(std::min<uint64_t>(total, kTraceRingCapacity));
    char hdr[192];
    std::snprintf(hdr, sizeof(hdr),
                  "[TRACE_DUMP:%s] CPU%u last %zu insns (total_seq=%llu PC=0x%016llx SP=0x%016llx SCTLR=0x%llx TCR=0x%llx TTBR1=0x%llx VBAR=0x%llx)",
                  reasonTag, cpu.cpuId, count,
                  static_cast<unsigned long long>(total),
                  static_cast<unsigned long long>(cpu.pc),
                  static_cast<unsigned long long>(cpu.spSel ? cpu.sp : cpu.spEl0),
                  static_cast<unsigned long long>(cpu.sctlrEl1),
                  static_cast<unsigned long long>(cpu.tcrEl1),
                  static_cast<unsigned long long>(cpu.ttbr1El1),
                  static_cast<unsigned long long>(cpu.vbarEl1));
    DualLogger::instance().log(LogStream::UartKernel, hdr);

    const uint64_t startSeq = (total > count) ? (total - count) : 0ULL;
    for (size_t i = 0; i < count; ++i) {
        const auto& e = cpu.traceRing[static_cast<size_t>((startSeq + i) % kTraceRingCapacity)];
        char line[160];
        std::snprintf(line, sizeof(line),
                      "  [-%02zu] PC=0x%016llx OPC=0x%08x ESR=0x%016llx FAR=0x%016llx",
                      count - i,
                      static_cast<unsigned long long>(e.pc),
                      e.insn,
                      static_cast<unsigned long long>(e.esrEl1),
                      static_cast<unsigned long long>(e.farEl1));
        DualLogger::instance().log(LogStream::UartKernel, line);
    }
    DualLogger::instance().flush();
}

void D10ApMachine::runNetworkPollLoop() {
    while (running_.load()) {
        slirp_.pollHostSockets();
        std::vector<uint8_t> rxFrame;
        if (slirp_.popRxFrame(rxFrame)) {
            {
                std::lock_guard<std::mutex> lock(stateMutex_);
                slirpNicRegs_.stagedRxFrame = std::move(rxFrame);
            }
            raiseAicIrq(32);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(33));
    }
}

void D10ApMachine::runCpuLoop(uint32_t cpuIdx) {
    Arm64VcpuState cpu{};
    cpu.cpuId = cpuIdx;

    if (cpuIdx == 0) {
        std::lock_guard<std::mutex> lock(stateMutex_);
        if (restoredUptimeOffsetMs_ > 0 && vcpu0Snapshot_.pc != 0) {
            cpu = vcpu0Snapshot_;
        } else {
            cpu.pc = loadedKernel_.entryPcPhys;
            cpu.x[0] = loadedKernel_.bootArgsPhys;
            cpu.sp = kGuestDramBase + 0x00700000ULL;
            cpu.spEl0 = cpu.sp;
        }
    } else {
        cpu.halted = true;
    }

    uint64_t localExecuted = 0;
    while (running_.load()) {
        if (cpu.halted) {
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            continue;
        }
        if (cpu.wfiWaiting) {
            const uint64_t nowTicks = monotonicCounterTicks();
            const bool physTimerReady = ((cpu.cntpCtlEl0 & 1ULL) != 0ULL) &&
                                        ((cpu.cntpCtlEl0 & 2ULL) == 0ULL) &&
                                        (nowTicks >= cpu.cntpCvalEl0);
            const bool virtTimerReady = ((cpu.cntvCtlEl0 & 1ULL) != 0ULL) &&
                                        ((cpu.cntvCtlEl0 & 2ULL) == 0ULL) &&
                                        (nowTicks >= cpu.cntvCvalEl0);
            if (physTimerReady || virtTimerReady || hasPendingAicIrq()) {
                cpu.wfiWaiting = false;
            } else {
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
                continue;
            }
        }
        bool fatalStop = false;
        if (!stepInstruction(cpu, fatalStop)) {
            cpu.halted = true;
            insnCount_.fetch_add(localExecuted & 0x3FFU);
            localExecuted = 0;
            if (cpuIdx == 0) {
                {
                    std::lock_guard<std::mutex> lock(stateMutex_);
                    vcpu0Snapshot_ = cpu;
                }
                if (fatalStop && !traceDumped_.exchange(true)) {
                    fatalHaltTriggered_.store(true);
                    dumpLastTraceToLogger("FATAL_HALT", cpu);
                    running_.store(false);
                    watchdog_.stop();
                    break;
                }
            }
            continue;
        }
        localExecuted++;
        if ((localExecuted & 0x3FFU) == 0U) {
            insnCount_.fetch_add(1024);
            if (cpuIdx == 0) {
                std::lock_guard<std::mutex> lock(stateMutex_);
                vcpu0Snapshot_ = cpu;
            }
        }
    }
    if (cpuIdx == 0) {
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            vcpu0Snapshot_ = cpu;
        }
        if (traceDumpRequested_.load() && !traceDumped_.exchange(true)) {
            dumpLastTraceToLogger("WATCHDOG_KERNEL_HANG", cpu);
        }
    }
    insnCount_.fetch_add(localExecuted & 0x3FFU);
}

bool D10ApMachine::stepInstruction(Arm64VcpuState& cpu, bool& outFatalStop) {
    outFatalStop = false;
    const uint32_t insn = static_cast<uint32_t>(readPhysical(cpu.pc, 4, &cpu));
    recordTraceEntry(cpu, cpu.pc, insn);

    if (insn == 0) {
        char buf[160];
        std::snprintf(buf, sizeof(buf),
                      "Fetched 0x00000000 (unmapped/zero insn) at PC=0x%016llx",
                      static_cast<unsigned long long>(cpu.pc));
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            haltReason_ = buf;
            lastError_ = buf;
            unhandledOpcode_ = 0;
            unhandledOpcodePc_ = cpu.pc;
        }
        DualLogger::instance().log(LogStream::UartKernel, std::string("[CPU0 HALT] ") + buf);
        outFatalStop = true;
        return false;
    }

    auto readReg = [&](uint32_t r, bool spAlias = false) -> uint64_t {
        if (r == 31) return spAlias ? (cpu.spSel ? cpu.sp : cpu.spEl0) : 0ULL;
        return cpu.x[r];
    };
    auto writeReg = [&](uint32_t r, uint64_t v, bool spAlias = false) {
        if (r == 31) {
            if (spAlias) {
                if (cpu.spSel) cpu.sp = v;
                else cpu.spEl0 = v;
            }
        } else {
            cpu.x[r] = v;
        }
    };

    const uint64_t nextPc = cpu.pc + 4;

    // 1. BR / BLR / RET
    if ((insn & 0xFF9FFC1FU) == 0xD61F0000U || (insn & 0xFFFFFC1FU) == 0xD65F0000U) {
        const uint32_t op = (insn >> 21) & 0x3U;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint64_t target = readReg(rn);
        if (op == 1U) cpu.x[30] = nextPc;
        if (target == 0ULL) {
            std::lock_guard<std::mutex> lock(stateMutex_);
            haltReason_ = "Branch to 0x0";
            lastError_ = haltReason_;
            outFatalStop = true;
            return false;
        }
        cpu.pc = target;
        return true;
    }

    // 1b. ERET
    if (insn == 0xD69F03E0U) {
        cpu.nzcv = static_cast<uint32_t>(cpu.spsrEl1 & 0xF0000000ULL);
        cpu.spSel = static_cast<uint32_t>(cpu.spsrEl1 & 1ULL);
        cpu.pc = cpu.elrEl1 != 0ULL ? cpu.elrEl1 : nextPc;
        return true;
    }

    // 2. Hints, Barriers, CLREX
    if ((insn & 0xFFFFF01FU) == 0xD503201FU || (insn & 0xFFFFF000U) == 0xD5033000U) {
        if (insn == 0xD503207FU) { // WFI: sleep briefly until timer or AIC IRQ fires
            cpu.wfiWaiting = true;
            cpu.pc = nextPc;
            return true;
        }
        if ((insn & 0xFFFFF0FFU) == 0xD503305FU) {
            cpu.exclusiveValid = false; // CLREX
        }
        cpu.pc = nextPc;
        return true;
    }

    // 2b. MSR PSTATE immediate (DAIFSet, DAIFClr, SPSel)
    if ((insn & 0xFFF8F01FU) == 0xD500401FU) {
        const uint32_t op1 = (insn >> 16) & 0x7U;
        const uint32_t crm = (insn >> 8) & 0xFU;
        const uint32_t op2 = (insn >> 5) & 0x7U;
        if (op1 == 0U && op2 == 5U) {
            cpu.spSel = crm & 1U;
        } else if (op1 == 3U && op2 == 6U) {
            cpu.daif |= (crm << 6); // DAIFSet
        } else if (op1 == 3U && op2 == 7U) {
            cpu.daif &= ~(crm << 6); // DAIFClr
        }
        cpu.pc = nextPc;
        return true;
    }

    // 2c. DC ZVA, AT (Address Translate), IC/DC/TLBI/SYSL maintenance ops
    if ((insn & 0xFFD80000U) == 0xD5080000U) {
        const bool isSysl = ((insn >> 21) & 1U) != 0U;
        if (isSysl) {
            const uint32_t rt = insn & 0x1FU;
            writeReg(rt, 0ULL);
        } else if ((insn & 0xFFFFFFE0U) == 0xD50B7420U) { // DC ZVA, Xt
            const uint32_t rt = insn & 0x1FU;
            const uint64_t lineBase = readReg(rt) & ~63ULL;
            for (uint64_t off = 0; off < 64ULL; off += 8ULL) {
                writePhysical(lineBase + off, 0ULL, 8, &cpu);
            }
        } else if ((insn & 0xFFF8FF00U) == 0xD5087800U) { // AT S1E1R/W/P, S1E0R/W -> PAR_EL1
            const uint32_t rt = insn & 0x1FU;
            const uint64_t va = readReg(rt);
            const bool highVa = ((va >> 55) & 1ULL) != 0ULL;
            const uint64_t ttbr = highVa ? cpu.ttbr1El1 : cpu.ttbr0El1;
            const uint64_t tsz = highVa ? ((cpu.tcrEl1 >> 16) & 0x3FULL) : (cpu.tcrEl1 & 0x3FULL);
            const uint32_t tgCode = highVa
                ? static_cast<uint32_t>((cpu.tcrEl1 >> 30) & 3ULL)
                : static_cast<uint32_t>((cpu.tcrEl1 >> 14) & 3ULL);
            uint64_t pa = 0;
            if (walkPageTables(va, ttbr, tsz, tgCode, highVa, pa)) {
                cpu.parEl1 = (pa & 0x0000FFFFFFFFF000ULL) | (0xFFULL << 56);
            } else {
                const uint64_t fallbackPa = translateGuestAddress(va, &cpu);
                if (fallbackPa != va || (fallbackPa >= kGuestDramBase && fallbackPa < kGuestDramBase + guestRamSize_)) {
                    cpu.parEl1 = (fallbackPa & 0x0000FFFFFFFFF000ULL) | (0xFFULL << 56);
                } else {
                    cpu.parEl1 = 0x1ULL | (0x5ULL << 1); // Translation fault F=1, FST=Level1
                }
            }
        }
        cpu.pc = nextPc;
        return true;
    }

    // 3. MRS / MSR System Registers
    if ((insn & 0xFFF00000U) == 0xD5300000U) { // MRS
        const uint32_t rt = insn & 0x1FU;
        const uint32_t sysEnc = (insn >> 5) & 0x7FFFU;
        const uint64_t nowTicks = monotonicCounterTicks();
        uint64_t val = 0;
        switch (sysEnc) {
            case encodeSysReg(3, 0, 0, 0, 0): val = kGuestMidrEl1; break;          // MIDR_EL1
            case encodeSysReg(3, 0, 0, 0, 5): val = 0x80000000ULL | cpu.cpuId; break; // MPIDR_EL1 (RES1 bit 31)
            case encodeSysReg(3, 0, 0, 4, 0): val = 0x0000000000000101ULL; break;  // ID_AA64PFR0_EL1
            case encodeSysReg(3, 0, 0, 5, 0): val = 0x0000000010305406ULL; break;  // ID_AA64DFR0_EL1
            case encodeSysReg(3, 0, 0, 6, 0): val = 0x0000000000011120ULL; break;  // ID_AA64ISAR0_EL1
            case encodeSysReg(3, 0, 0, 7, 0): val = 0x0000000000101122ULL; break;  // ID_AA64MMFR0_EL1 (TGran16=1!)
            case encodeSysReg(3, 0, 1, 0, 0): val = cpu.sctlrEl1; break;           // SCTLR_EL1
            case encodeSysReg(3, 0, 1, 0, 1): val = cpu.actlrEl1; break;           // ACTLR_EL1
            case encodeSysReg(3, 0, 1, 0, 2): val = cpu.cpacrEl1; break;           // CPACR_EL1
            case encodeSysReg(3, 0, 2, 0, 0): val = cpu.ttbr0El1; break;           // TTBR0_EL1
            case encodeSysReg(3, 0, 2, 0, 1): val = cpu.ttbr1El1; break;           // TTBR1_EL1
            case encodeSysReg(3, 0, 2, 0, 2): val = cpu.tcrEl1; break;             // TCR_EL1
            case encodeSysReg(3, 0, 4, 0, 0): val = cpu.spsrEl1; break;            // SPSR_EL1
            case encodeSysReg(3, 0, 4, 0, 1): val = cpu.elrEl1; break;             // ELR_EL1
            case encodeSysReg(3, 0, 4, 1, 0): val = cpu.spEl0; break;              // SP_EL0
            case encodeSysReg(3, 0, 4, 2, 0): val = cpu.spSel; break;              // SPSel
            case encodeSysReg(3, 0, 4, 2, 2): val = 4ULL; break;                   // CurrentEL (EL1 = 1 << 2)
            case encodeSysReg(3, 0, 5, 1, 0): val = cpu.afsr0El1; break;           // AFSR0_EL1
            case encodeSysReg(3, 0, 5, 1, 1): val = cpu.afsr1El1; break;           // AFSR1_EL1
            case encodeSysReg(3, 0, 5, 2, 0): val = cpu.esrEl1; break;             // ESR_EL1
            case encodeSysReg(3, 0, 6, 0, 0): val = cpu.farEl1; break;             // FAR_EL1
            case encodeSysReg(3, 0, 7, 4, 0): val = cpu.parEl1; break;             // PAR_EL1
            case encodeSysReg(3, 0, 10, 2, 0): val = cpu.mairEl1; break;           // MAIR_EL1
            case encodeSysReg(3, 0, 10, 3, 0): val = cpu.amairEl1; break;          // AMAIR_EL1
            case encodeSysReg(3, 0, 12, 0, 0): val = cpu.vbarEl1; break;           // VBAR_EL1
            case encodeSysReg(3, 0, 12, 1, 0): val = hasPendingAicIrq() ? (1ULL << 7) : 0ULL; break; // ISR_EL1
            case encodeSysReg(3, 0, 13, 0, 1): val = cpu.contextidrEl1; break;     // CONTEXTIDR_EL1
            case encodeSysReg(3, 0, 13, 0, 4): val = cpu.tpidrEl1; break;          // TPIDR_EL1
            case encodeSysReg(3, 0, 14, 1, 0): val = cpu.cntkctlEl1; break;        // CNTKCTL_EL1
            case encodeSysReg(3, 1, 0, 0, 0): val = 0x701FE019ULL; break;          // CCSIDR_EL1
            case encodeSysReg(3, 1, 0, 0, 1): val = 0x0A200023ULL; break;          // CLIDR_EL1
            case encodeSysReg(3, 2, 0, 0, 0): val = cpu.csselrEl1; break;          // CSSELR_EL1
            case encodeSysReg(3, 3, 0, 0, 1): val = 0x8444C004ULL; break;          // CTR_EL0
            case encodeSysReg(3, 3, 0, 0, 7): val = 0x4ULL; break;                 // DCZID_EL0 (64B lines)
            case encodeSysReg(3, 3, 4, 2, 0): val = cpu.nzcv; break;               // NZCV
            case encodeSysReg(3, 3, 4, 2, 1): val = cpu.daif; break;               // DAIF
            case encodeSysReg(3, 3, 4, 4, 0): val = cpu.fpcr; break;               // FPCR
            case encodeSysReg(3, 3, 4, 4, 1): val = cpu.fpsr; break;               // FPSR
            case encodeSysReg(3, 3, 9, 12, 0): val = cpu.pmcrEl0; break;           // PMCR_EL0
            case encodeSysReg(3, 3, 9, 12, 1): val = cpu.pmcntenEl0; break;        // PMCNTENSET_EL0
            case encodeSysReg(3, 3, 9, 13, 0): val = nowTicks * 75ULL; break;      // PMCCNTR_EL0 (~1.8GHz cycle counter)
            case encodeSysReg(3, 3, 13, 0, 2): val = cpu.tpidrEl0; break;          // TPIDR_EL0
            case encodeSysReg(3, 3, 13, 0, 3): val = cpu.tpidrRoEl0; break;        // TPIDRRO_EL0
            case encodeSysReg(3, 3, 14, 0, 0): val = kGuestCntFrqHz; break;        // CNTFRQ_EL0 (0x5F00)
            case encodeSysReg(3, 3, 14, 0, 1): val = nowTicks; break;              // CNTPCT_EL0 (0x5F01)
            case encodeSysReg(3, 3, 14, 0, 2): val = nowTicks; break;              // CNTVCT_EL0 (0x5F02)
            case encodeSysReg(3, 3, 14, 2, 0):                                     // CNTP_TVAL_EL0 (0x5F10)
                val = static_cast<uint64_t>(static_cast<uint32_t>(static_cast<int32_t>(cpu.cntpCvalEl0 - nowTicks)));
                break;
            case encodeSysReg(3, 3, 14, 2, 1): {                                   // CNTP_CTL_EL0 (0x5F11)
                uint64_t ctl = cpu.cntpCtlEl0 & ~4ULL;
                if ((ctl & 1ULL) != 0ULL && nowTicks >= cpu.cntpCvalEl0) ctl |= 4ULL;
                val = ctl;
                break;
            }
            case encodeSysReg(3, 3, 14, 2, 2): val = cpu.cntpCvalEl0; break;       // CNTP_CVAL_EL0 (0x5F12)
            case encodeSysReg(3, 3, 14, 3, 0):                                     // CNTV_TVAL_EL0 (0x5F18)
                val = static_cast<uint64_t>(static_cast<uint32_t>(static_cast<int32_t>(cpu.cntvCvalEl0 - nowTicks)));
                break;
            case encodeSysReg(3, 3, 14, 3, 1): {                                   // CNTV_CTL_EL0 (0x5F19)
                uint64_t ctl = cpu.cntvCtlEl0 & ~4ULL;
                if ((ctl & 1ULL) != 0ULL && nowTicks >= cpu.cntvCvalEl0) ctl |= 4ULL;
                val = ctl;
                break;
            }
            case encodeSysReg(3, 3, 14, 3, 2): val = cpu.cntvCvalEl0; break;       // CNTV_CVAL_EL0 (0x5F1A)
            default: {
                // Apple A10 implementation-defined registers (S3_x_c15_...)
                for (uint32_t i = 0; i < cpu.implDefCount; ++i) {
                    if (cpu.implDefKeys[i] == sysEnc) {
                        val = cpu.implDefVals[i];
                        break;
                    }
                }
                if (((sysEnc >> 7) & 0xFU) == 15U && ((sysEnc >> 11) & 0x7U) == 2U && ((sysEnc >> 3) & 0xFU) == 0U) {
                    // Apple S3_2_c15_c0_x PMU counter fallback -> advance with monotonic cycles
                    val = nowTicks * 75ULL;
                }
                break;
            }
        }
        writeReg(rt, val);
        cpu.pc = nextPc;
        return true;
    }
    if ((insn & 0xFFF00000U) == 0xD5100000U) { // MSR
        const uint32_t rt = insn & 0x1FU;
        const uint32_t sysEnc = (insn >> 5) & 0x7FFFU;
        const uint64_t val = readReg(rt);
        const uint64_t nowTicks = monotonicCounterTicks();
        switch (sysEnc) {
            case encodeSysReg(3, 0, 1, 0, 0): cpu.sctlrEl1 = val; break;
            case encodeSysReg(3, 0, 1, 0, 1): cpu.actlrEl1 = val; break;
            case encodeSysReg(3, 0, 1, 0, 2): cpu.cpacrEl1 = val; break;
            case encodeSysReg(3, 0, 2, 0, 0): cpu.ttbr0El1 = val; break;
            case encodeSysReg(3, 0, 2, 0, 1): cpu.ttbr1El1 = val; break;
            case encodeSysReg(3, 0, 2, 0, 2): cpu.tcrEl1 = val; break;
            case encodeSysReg(3, 0, 4, 0, 0): cpu.spsrEl1 = val; break;
            case encodeSysReg(3, 0, 4, 0, 1): cpu.elrEl1 = val; break;
            case encodeSysReg(3, 0, 4, 1, 0): cpu.spEl0 = val; break;
            case encodeSysReg(3, 0, 4, 2, 0): cpu.spSel = static_cast<uint32_t>(val & 1ULL); break;
            case encodeSysReg(3, 0, 5, 1, 0): cpu.afsr0El1 = val; break;
            case encodeSysReg(3, 0, 5, 1, 1): cpu.afsr1El1 = val; break;
            case encodeSysReg(3, 0, 5, 2, 0): cpu.esrEl1 = val; break;
            case encodeSysReg(3, 0, 6, 0, 0): cpu.farEl1 = val; break;
            case encodeSysReg(3, 0, 7, 4, 0): cpu.parEl1 = val; break;
            case encodeSysReg(3, 0, 10, 2, 0): cpu.mairEl1 = val; break;
            case encodeSysReg(3, 0, 10, 3, 0): cpu.amairEl1 = val; break;
            case encodeSysReg(3, 0, 12, 0, 0): cpu.vbarEl1 = val; break;
            case encodeSysReg(3, 0, 13, 0, 1): cpu.contextidrEl1 = val; break;
            case encodeSysReg(3, 0, 13, 0, 4): cpu.tpidrEl1 = val; break;
            case encodeSysReg(3, 0, 14, 1, 0): cpu.cntkctlEl1 = val; break;
            case encodeSysReg(3, 2, 0, 0, 0): cpu.csselrEl1 = val; break;
            case encodeSysReg(3, 3, 4, 2, 0): cpu.nzcv = static_cast<uint32_t>(val & 0xF0000000ULL); break;
            case encodeSysReg(3, 3, 4, 2, 1): cpu.daif = static_cast<uint32_t>(val & 0x3C0ULL); break;
            case encodeSysReg(3, 3, 4, 4, 0): cpu.fpcr = static_cast<uint32_t>(val); break;
            case encodeSysReg(3, 3, 4, 4, 1): cpu.fpsr = static_cast<uint32_t>(val); break;
            case encodeSysReg(3, 3, 9, 12, 0): cpu.pmcrEl0 = val; break;
            case encodeSysReg(3, 3, 9, 12, 1): cpu.pmcntenEl0 |= val; break;
            case encodeSysReg(3, 3, 9, 12, 2): cpu.pmcntenEl0 &= ~val; break;
            case encodeSysReg(3, 3, 13, 0, 2): cpu.tpidrEl0 = val; break;
            case encodeSysReg(3, 3, 13, 0, 3): cpu.tpidrRoEl0 = val; break;
            case encodeSysReg(3, 3, 14, 2, 0): cpu.cntpCvalEl0 = nowTicks + static_cast<uint64_t>(signExtend(val, 32)); break;
            case encodeSysReg(3, 3, 14, 2, 1): cpu.cntpCtlEl0 = val & 3ULL; break;
            case encodeSysReg(3, 3, 14, 2, 2): cpu.cntpCvalEl0 = val; break;
            case encodeSysReg(3, 3, 14, 3, 0): cpu.cntvCvalEl0 = nowTicks + static_cast<uint64_t>(signExtend(val, 32)); break;
            case encodeSysReg(3, 3, 14, 3, 1): cpu.cntvCtlEl0 = val & 3ULL; break;
            case encodeSysReg(3, 3, 14, 3, 2): cpu.cntvCvalEl0 = val; break;
            default: {
                bool stored = false;
                for (uint32_t i = 0; i < cpu.implDefCount; ++i) {
                    if (cpu.implDefKeys[i] == sysEnc) {
                        cpu.implDefVals[i] = val;
                        stored = true;
                        break;
                    }
                }
                if (!stored && cpu.implDefCount < cpu.implDefKeys.size()) {
                    cpu.implDefKeys[cpu.implDefCount] = sysEnc;
                    cpu.implDefVals[cpu.implDefCount] = val;
                    cpu.implDefCount++;
                }
                break;
            }
        }
        cpu.pc = nextPc;
        return true;
    }

    // 3b. Exception generation: SVC / BRK
    if ((insn & 0xFFE0001FU) == 0xD4000001U || (insn & 0xFFE0001FU) == 0xD4200000U) {
        const bool isBrk = ((insn >> 21) & 1U) != 0U;
        const uint32_t imm16 = (insn >> 5) & 0xFFFFU;
        if (!isBrk && cpu.vbarEl1 != 0ULL) {
            cpu.elrEl1 = nextPc;
            cpu.spsrEl1 = cpu.nzcv | cpu.daif | (cpu.spSel & 1U) | 0x4ULL;
            cpu.esrEl1 = (0x15ULL << 26) | imm16;
            cpu.spSel = 1U;
            cpu.pc = cpu.vbarEl1 + 0x200ULL;
            return true;
        }
        char buf[128];
        std::snprintf(buf, sizeof(buf),
                      "%s #0x%x at PC=0x%016llx",
                      isBrk ? "BRK trap" : "SVC without VBAR",
                      imm16, static_cast<unsigned long long>(cpu.pc));
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            haltReason_ = buf;
            lastError_ = buf;
            unhandledOpcode_ = insn;
            unhandledOpcodePc_ = cpu.pc;
        }
        DualLogger::instance().log(LogStream::UartKernel, std::string("[CPU TRAP] ") + buf);
        outFatalStop = true;
        return false;
    }

    // 4. ADR / ADRP
    if ((insn & 0x1F000000U) == 0x10000000U) {
        const bool isAdrp = (insn >> 31) & 1U;
        const uint32_t rd = insn & 0x1FU;
        const uint64_t immhi = (insn >> 5) & 0x7FFFFU;
        const uint64_t immlo = (insn >> 29) & 0x3U;
        int64_t imm = signExtend((immhi << 2) | immlo, 21);
        if (isAdrp) {
            imm <<= 12;
            writeReg(rd, (cpu.pc & ~0xFFFULL) + static_cast<uint64_t>(imm));
        } else {
            writeReg(rd, cpu.pc + static_cast<uint64_t>(imm));
        }
        cpu.pc = nextPc;
        return true;
    }

    // 5. MOVZ / MOVK / MOVN
    if ((insn & 0x1F800000U) == 0x12800000U) {
        const bool is64 = (insn >> 31) & 1U;
        const uint32_t opc = (insn >> 29) & 0x3U;
        const uint32_t hw = (insn >> 21) & 0x3U;
        const uint64_t imm16 = (insn >> 5) & 0xFFFFU;
        const uint32_t rd = insn & 0x1FU;
        const uint32_t shift = hw * 16U;
        uint64_t res = 0;
        if (opc == 2) res = imm16 << shift;
        else if (opc == 3) res = (readReg(rd) & ~(0xFFFFULL << shift)) | (imm16 << shift);
        else if (opc == 0) res = ~(imm16 << shift);
        if (!is64) res &= 0xFFFFFFFFULL;
        writeReg(rd, res);
        cpu.pc = nextPc;
        return true;
    }

    // 5b. Bitmask immediate logical: AND / ORR / EOR / ANDS (bits 28..23 == 100100)
    if ((insn & 0x1F800000U) == 0x12000000U) {
        const bool is64 = (insn >> 31) & 1U;
        const uint32_t opc = (insn >> 29) & 0x3U;
        const uint32_t nBit = (insn >> 22) & 1U;
        const uint32_t immr = (insn >> 16) & 0x3FU;
        const uint32_t imms = (insn >> 10) & 0x3FU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;
        uint64_t imm = 0, tmask = 0;
        if (decodeBitMasks(nBit, imms, immr, is64, imm, tmask)) {
            uint64_t a = readReg(rn);
            if (!is64) a &= 0xFFFFFFFFULL;
            uint64_t res = 0;
            if (opc == 0 || opc == 3) res = a & imm;
            else if (opc == 1) res = a | imm;
            else res = a ^ imm;
            if (!is64) res &= 0xFFFFFFFFULL;
            if (opc == 3) {
                cpu.nzcv = computeNzcvLogic(res, is64);
                writeReg(rd, res, false);
            } else {
                writeReg(rd, res, true);
            }
            cpu.pc = nextPc;
            return true;
        }
    }

    // 5c. Bitfield: SBFM / BFM / UBFM (bits 28..23 == 100110)
    if ((insn & 0x1F800000U) == 0x13000000U) {
        const bool is64 = (insn >> 31) & 1U;
        const uint32_t opc = (insn >> 29) & 0x3U;
        const uint32_t nBit = (insn >> 22) & 1U;
        const uint32_t immr = (insn >> 16) & 0x3FU;
        const uint32_t imms = (insn >> 10) & 0x3FU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;
        const uint32_t width = is64 ? 64U : 32U;
        if (opc <= 2U && (is64 ? nBit == 1U : nBit == 0U)) {
            uint64_t src = readReg(rn);
            if (!is64) src &= 0xFFFFFFFFULL;
            uint64_t res = 0;
            if (imms >= immr) {
                const uint32_t len = imms - immr + 1U;
                const uint64_t fieldMask = (len >= 64U) ? ~0ULL : ((1ULL << len) - 1ULL);
                const uint64_t extracted = (src >> immr) & fieldMask;
                if (opc == 0U) { // SBFM
                    res = static_cast<uint64_t>(signExtend(extracted, static_cast<int>(len)));
                } else if (opc == 1U) { // BFM
                    const uint64_t dst = readReg(rd);
                    res = (dst & ~fieldMask) | extracted;
                } else { // UBFM
                    res = extracted;
                }
            } else {
                const uint32_t lsb = width - immr;
                const uint32_t len = imms + 1U;
                const uint64_t fieldMask = (len >= 64U) ? ~0ULL : ((1ULL << len) - 1ULL);
                const uint64_t shifted = (src & fieldMask) << lsb;
                if (opc == 0U) { // SBFM
                    const uint64_t topBit = (((src >> imms) & 1ULL) != 0ULL && (lsb + len < 64U))
                        ? (~0ULL << (lsb + len)) : 0ULL;
                    res = shifted | topBit;
                } else if (opc == 1U) { // BFM
                    const uint64_t dst = readReg(rd);
                    res = (dst & ~(fieldMask << lsb)) | shifted;
                } else { // UBFM
                    res = shifted;
                }
            }
            if (!is64) res &= 0xFFFFFFFFULL;
            writeReg(rd, res);
            cpu.pc = nextPc;
            return true;
        }
    }

    // 5d. EXTR (bits 28..23 == 100111)
    if ((insn & 0x1FE00000U) == 0x13800000U) {
        const bool is64 = (insn >> 31) & 1U;
        const uint32_t rm = (insn >> 16) & 0x1FU;
        const uint32_t imms = (insn >> 10) & 0x3FU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;
        const uint32_t width = is64 ? 64U : 32U;
        const uint32_t lsb = imms & (width - 1U);
        uint64_t hi = readReg(rn);
        uint64_t lo = readReg(rm);
        if (!is64) {
            hi &= 0xFFFFFFFFULL;
            lo &= 0xFFFFFFFFULL;
        }
        uint64_t res = (lsb == 0) ? lo : ((lo >> lsb) | (hi << (width - lsb)));
        if (!is64) res &= 0xFFFFFFFFULL;
        writeReg(rd, res);
        cpu.pc = nextPc;
        return true;
    }

    // 6. B / BL unconditional
    if ((insn & 0x7C000000U) == 0x14000000U) {
        const bool isLink = (insn >> 31) & 1U;
        const int64_t offset = signExtend(insn & 0x03FFFFFFU, 26) * 4;
        if (isLink) cpu.x[30] = nextPc;
        cpu.pc = static_cast<uint64_t>(static_cast<int64_t>(cpu.pc) + offset);
        return true;
    }

    // 7. B.cond
    if ((insn & 0xFF000010U) == 0x54000000U) {
        const uint32_t cond = insn & 0xFU;
        if (checkCondition(cond, cpu.nzcv)) {
            const int64_t offset = signExtend((insn >> 5) & 0x7FFFFU, 19) * 4;
            cpu.pc = static_cast<uint64_t>(static_cast<int64_t>(cpu.pc) + offset);
            return true;
        }
        cpu.pc = nextPc;
        return true;
    }

    // 8. CBZ / CBNZ
    if ((insn & 0x7E000000U) == 0x34000000U) {
        const bool is64 = (insn >> 31) & 1U;
        const bool isNz = (insn >> 24) & 1U;
        const uint32_t rt = insn & 0x1FU;
        uint64_t val = readReg(rt);
        if (!is64) val &= 0xFFFFFFFFULL;
        const bool taken = isNz ? (val != 0) : (val == 0);
        if (taken) {
            const int64_t offset = signExtend((insn >> 5) & 0x7FFFFU, 19) * 4;
            cpu.pc = static_cast<uint64_t>(static_cast<int64_t>(cpu.pc) + offset);
            return true;
        }
        cpu.pc = nextPc;
        return true;
    }

    // 8b. TBZ / TBNZ
    if ((insn & 0x7E000000U) == 0x36000000U) {
        const uint32_t bitHi = ((insn >> 31) & 1U) << 5;
        const uint32_t bitLo = (insn >> 19) & 0x1FU;
        const uint32_t bitPos = bitHi | bitLo;
        const bool isNz = (insn >> 24) & 1U;
        const uint32_t rt = insn & 0x1FU;
        const bool bitSet = ((readReg(rt) >> bitPos) & 1ULL) != 0ULL;
        if (bitSet == isNz) {
            const int64_t offset = signExtend((insn >> 5) & 0x3FFFU, 14) * 4;
            cpu.pc = static_cast<uint64_t>(static_cast<int64_t>(cpu.pc) + offset);
            return true;
        }
        cpu.pc = nextPc;
        return true;
    }

    // 9. ADD / SUB immediate
    if ((insn & 0x1F000000U) == 0x11000000U) {
        const bool is64 = (insn >> 31) & 1U;
        const bool isSub = (insn >> 30) & 1U;
        const bool setFlags = (insn >> 29) & 1U;
        const bool sh = (insn >> 22) & 1U;
        uint64_t imm12 = (insn >> 10) & 0xFFFU;
        if (sh) imm12 <<= 12;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;
        uint64_t a = readReg(rn, true);
        if (!is64) a &= 0xFFFFFFFFULL;
        uint64_t res = isSub ? (a - imm12) : (a + imm12);
        if (!is64) res &= 0xFFFFFFFFULL;
        if (setFlags) {
            cpu.nzcv = isSub ? computeNzcvSub(a, imm12, res, is64)
                             : computeNzcvAdd(a, imm12, res, is64);
        }
        writeReg(rd, res, !setFlags);
        cpu.pc = nextPc;
        return true;
    }

    // 9b. ADD / SUB shifted register
    if ((insn & 0x1F200000U) == 0x0B000000U) {
        const bool is64 = (insn >> 31) & 1U;
        const bool isSub = (insn >> 30) & 1U;
        const bool setFlags = (insn >> 29) & 1U;
        const uint32_t shiftType = (insn >> 22) & 0x3U;
        const uint32_t rm = (insn >> 16) & 0x1FU;
        const uint32_t imm6 = (insn >> 10) & 0x3FU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;
        uint64_t a = readReg(rn);
        if (!is64) a &= 0xFFFFFFFFULL;
        const uint64_t b = applyShift64(readReg(rm), shiftType, imm6, is64);
        uint64_t res = isSub ? (a - b) : (a + b);
        if (!is64) res &= 0xFFFFFFFFULL;
        if (setFlags) {
            cpu.nzcv = isSub ? computeNzcvSub(a, b, res, is64)
                             : computeNzcvAdd(a, b, res, is64);
        }
        writeReg(rd, res);
        cpu.pc = nextPc;
        return true;
    }

    // 9b-ext. ADD / SUB extended register (bits 28..21 == 01011001)
    if ((insn & 0x1FE00000U) == 0x0B200000U) {
        const bool is64 = (insn >> 31) & 1U;
        const bool isSub = (insn >> 30) & 1U;
        const bool setFlags = (insn >> 29) & 1U;
        const uint32_t rm = (insn >> 16) & 0x1FU;
        const uint32_t option = (insn >> 13) & 0x7U;
        const uint32_t imm3 = (insn >> 10) & 0x7U;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;
        uint64_t a = readReg(rn, true);
        if (!is64) a &= 0xFFFFFFFFULL;
        const uint64_t b = extendValue(readReg(rm), option, imm3, is64);
        uint64_t res = isSub ? (a - b) : (a + b);
        if (!is64) res &= 0xFFFFFFFFULL;
        if (setFlags) {
            cpu.nzcv = isSub ? computeNzcvSub(a, b, res, is64)
                             : computeNzcvAdd(a, b, res, is64);
        }
        writeReg(rd, res, !setFlags);
        cpu.pc = nextPc;
        return true;
    }

    // 9c. Logical shifted register: AND / ORR (MOV) / EOR / ANDS (TST)
    if ((insn & 0x1F000000U) == 0x0A000000U) {
        const bool is64 = (insn >> 31) & 1U;
        const uint32_t opc = (insn >> 29) & 0x3U;
        const uint32_t shiftType = (insn >> 22) & 0x3U;
        const bool invert = (insn >> 21) & 1U;
        const uint32_t rm = (insn >> 16) & 0x1FU;
        const uint32_t imm6 = (insn >> 10) & 0x3FU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;
        uint64_t a = readReg(rn);
        if (!is64) a &= 0xFFFFFFFFULL;
        uint64_t b = applyShift64(readReg(rm), shiftType, imm6, is64);
        if (invert) b = is64 ? ~b : (~b & 0xFFFFFFFFULL);
        uint64_t res = 0;
        if (opc == 0 || opc == 3) res = a & b;
        else if (opc == 1) res = a | b;
        else res = a ^ b;
        if (!is64) res &= 0xFFFFFFFFULL;
        if (opc == 3) cpu.nzcv = computeNzcvLogic(res, is64);
        writeReg(rd, res);
        cpu.pc = nextPc;
        return true;
    }

    // 9d. ADC / ADCS / SBC / SBCS
    if ((insn & 0x1FE0FC00U) == 0x1A000000U) {
        const bool is64 = (insn >> 31) & 1U;
        const bool isSub = (insn >> 30) & 1U;
        const bool setFlags = (insn >> 29) & 1U;
        const uint32_t rm = (insn >> 16) & 0x1FU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;
        uint64_t a = readReg(rn);
        uint64_t b = readReg(rm);
        if (!is64) {
            a &= 0xFFFFFFFFULL;
            b &= 0xFFFFFFFFULL;
        }
        const uint64_t c = (cpu.nzcv >> 29) & 1U;
        uint64_t res = isSub ? (a - b - (1ULL - c)) : (a + b + c);
        if (!is64) res &= 0xFFFFFFFFULL;
        if (setFlags) {
            cpu.nzcv = isSub ? computeNzcvSub(a, b + (1ULL - c), res, is64)
                             : computeNzcvAdd(a, b + c, res, is64);
        }
        writeReg(rd, res);
        cpu.pc = nextPc;
        return true;
    }

    // 9e. Conditional Select: CSEL / CSINC / CSINV / CSNEG (bits 28..21 == 11010100, op2[11:10] == 00)
    if ((insn & 0x1FE00800U) == 0x1A800000U) {
        const bool is64 = (insn >> 31) & 1U;
        const bool invertOrNeg = ((insn >> 30) & 1U) != 0U;
        const uint32_t op2 = (insn >> 10) & 0x1U;
        const uint32_t cond = (insn >> 12) & 0xFU;
        const uint32_t rm = (insn >> 16) & 0x1FU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;
        uint64_t res = 0;
        if (checkCondition(cond, cpu.nzcv)) {
            res = readReg(rn);
        } else {
            res = readReg(rm);
            if (!is64) res &= 0xFFFFFFFFULL;
            if (invertOrNeg) {
                res = op2 ? (~res + 1ULL) : ~res;
            } else if (op2) {
                res += 1ULL;
            }
        }
        if (!is64) res &= 0xFFFFFFFFULL;
        writeReg(rd, res);
        cpu.pc = nextPc;
        return true;
    }

    // 9f. CCMP / CCMN (bits 28..21 == 11010010)
    if ((insn & 0x3FE00410U) == 0x3A400000U) {
        const bool is64 = (insn >> 31) & 1U;
        const bool isSub = ((insn >> 30) & 1U) != 0U;
        const bool isImm = ((insn >> 11) & 1U) != 0U;
        const uint32_t rmOrImm = (insn >> 16) & 0x1FU;
        const uint32_t cond = (insn >> 12) & 0xFU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t nzcvImm = insn & 0xFU;
        if (checkCondition(cond, cpu.nzcv)) {
            uint64_t a = readReg(rn);
            uint64_t b = isImm ? rmOrImm : readReg(rmOrImm);
            if (!is64) {
                a &= 0xFFFFFFFFULL;
                b &= 0xFFFFFFFFULL;
            }
            uint64_t res = isSub ? (a - b) : (a + b);
            if (!is64) res &= 0xFFFFFFFFULL;
            cpu.nzcv = isSub ? computeNzcvSub(a, b, res, is64)
                             : computeNzcvAdd(a, b, res, is64);
        } else {
            cpu.nzcv = nzcvImm << 28;
        }
        cpu.pc = nextPc;
        return true;
    }

    // 9g. Data-Processing (2 source): UDIV, SDIV, LSLV, LSRV, ASRV, RORV
    if ((insn & 0x5FE00000U) == 0x1AC00000U) {
        const bool is64 = (insn >> 31) & 1U;
        const uint32_t opcode = (insn >> 10) & 0x3FU;
        const uint32_t rm = (insn >> 16) & 0x1FU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;
        uint64_t a = readReg(rn);
        uint64_t b = readReg(rm);
        if (!is64) {
            a &= 0xFFFFFFFFULL;
            b &= 0xFFFFFFFFULL;
        }
        uint64_t res = 0;
        bool handled = true;
        switch (opcode) {
            case 2: // UDIV
                res = (b == 0) ? 0ULL : (a / b);
                break;
            case 3: // SDIV
                if (b == 0) res = 0ULL;
                else if (is64) res = static_cast<uint64_t>(static_cast<int64_t>(a) / static_cast<int64_t>(b));
                else res = static_cast<uint64_t>(static_cast<int32_t>(a) / static_cast<int32_t>(b)) & 0xFFFFFFFFULL;
                break;
            case 8:  res = applyShift64(a, 0, static_cast<uint32_t>(b), is64); break; // LSLV
            case 9:  res = applyShift64(a, 1, static_cast<uint32_t>(b), is64); break; // LSRV
            case 10: res = applyShift64(a, 2, static_cast<uint32_t>(b), is64); break; // ASRV
            case 11: res = applyShift64(a, 3, static_cast<uint32_t>(b), is64); break; // RORV
            default: handled = false; break;
        }
        if (handled) {
            if (!is64) res &= 0xFFFFFFFFULL;
            writeReg(rd, res);
            cpu.pc = nextPc;
            return true;
        }
    }

    // 9h. Data-Processing (1 source): RBIT, REV16, REV32, REV, CLZ, CLS
    if ((insn & 0x5FFFF000U) == 0x5AC00000U) {
        const bool is64 = (insn >> 31) & 1U;
        const uint32_t opcode = (insn >> 10) & 0x3FU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;
        uint64_t v = readReg(rn);
        if (!is64) v &= 0xFFFFFFFFULL;
        uint64_t res = 0;
        bool handled = true;
        if (opcode == 0U) { // RBIT
            const uint32_t w = is64 ? 64U : 32U;
            for (uint32_t i = 0; i < w; ++i) {
                if ((v >> i) & 1ULL) res |= (1ULL << (w - 1U - i));
            }
        } else if (opcode == 1U) { // REV16
            const uint32_t lanes = is64 ? 4U : 2U;
            for (uint32_t i = 0; i < lanes; ++i) {
                const uint64_t hw = (v >> (i * 16U)) & 0xFFFFULL;
                const uint64_t swapped = ((hw & 0xFFULL) << 8) | ((hw >> 8) & 0xFFULL);
                res |= (swapped << (i * 16U));
            }
        } else if (opcode == 2U || (opcode == 3U && is64)) { // REV32 / REV64 / REV32-in-32
            if (!is64) {
                res = __builtin_bswap32(static_cast<uint32_t>(v));
            } else if (opcode == 3U) {
                res = __builtin_bswap64(v);
            } else {
                const uint32_t lo = __builtin_bswap32(static_cast<uint32_t>(v & 0xFFFFFFFFULL));
                const uint32_t hi = __builtin_bswap32(static_cast<uint32_t>(v >> 32));
                res = (static_cast<uint64_t>(hi) << 32) | lo;
            }
        } else if (opcode == 4U) { // CLZ
            if (v == 0) res = is64 ? 64ULL : 32ULL;
            else res = is64 ? static_cast<uint64_t>(__builtin_clzll(v))
                            : static_cast<uint64_t>(__builtin_clz(static_cast<uint32_t>(v)));
        } else if (opcode == 5U) { // CLS
            const uint64_t shifted = is64 ? (v ^ (v >> 1)) : ((v ^ (v >> 1)) & 0x7FFFFFFFULL);
            const uint64_t topMask = is64 ? 0x7FFFFFFFFFFFFFFFULL : 0x7FFFFFFFULL;
            const uint64_t masked = shifted & topMask;
            if (masked == 0) res = is64 ? 63ULL : 31ULL;
            else res = is64 ? static_cast<uint64_t>(__builtin_clzll(masked) - 1)
                            : static_cast<uint64_t>(__builtin_clz(static_cast<uint32_t>(masked)) - 1);
        } else {
            handled = false;
        }
        if (handled) {
            if (!is64) res &= 0xFFFFFFFFULL;
            writeReg(rd, res);
            cpu.pc = nextPc;
            return true;
        }
    }

    // 9i. Data-Processing (3 source): MADD / MSUB / MUL / SMADDL / UMADDL / SMULH / UMULH
    if ((insn & 0x1F000000U) == 0x1B000000U) {
        const bool is64 = (insn >> 31) & 1U;
        const uint32_t op31 = (insn >> 21) & 0x7U;
        const bool o0 = ((insn >> 15) & 1U) != 0U;
        const uint32_t rm = (insn >> 16) & 0x1FU;
        const uint32_t ra = (insn >> 10) & 0x1FU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;
        if (op31 == 0U) {
            uint64_t a = readReg(rn);
            uint64_t b = readReg(rm);
            uint64_t acc = readReg(ra);
            uint64_t prod = a * b;
            uint64_t res = o0 ? (acc - prod) : (acc + prod);
            if (!is64) res &= 0xFFFFFFFFULL;
            writeReg(rd, res);
            cpu.pc = nextPc;
            return true;
        } else if (is64 && (op31 == 1U || op31 == 5U)) {
            const uint64_t acc = readReg(ra);
            uint64_t prod = 0;
            if (op31 == 1U) {
                prod = static_cast<uint64_t>(static_cast<int64_t>(static_cast<int32_t>(readReg(rn))) *
                                             static_cast<int64_t>(static_cast<int32_t>(readReg(rm))));
            } else {
                prod = (readReg(rn) & 0xFFFFFFFFULL) * (readReg(rm) & 0xFFFFFFFFULL);
            }
            writeReg(rd, o0 ? (acc - prod) : (acc + prod));
            cpu.pc = nextPc;
            return true;
        } else if (is64 && !o0 && (op31 == 2U || op31 == 6U)) { // SMULH / UMULH
            uint64_t hi = 0;
            if (op31 == 2U) {
                const __int128 prod = static_cast<__int128>(static_cast<int64_t>(readReg(rn))) *
                                      static_cast<__int128>(static_cast<int64_t>(readReg(rm)));
                hi = static_cast<uint64_t>(prod >> 64);
            } else {
                const unsigned __int128 prod = static_cast<unsigned __int128>(readReg(rn)) *
                                               static_cast<unsigned __int128>(readReg(rm));
                hi = static_cast<uint64_t>(prod >> 64);
            }
            writeReg(rd, hi);
            cpu.pc = nextPc;
            return true;
        }
    }

    // 10. LDR / PRFM literal (PC-relative: bits 29..27 == 011, V=0 or V=1)
    if ((insn & 0x3B000000U) == 0x18000000U) {
        const uint32_t opc = (insn >> 30) & 0x3U;
        const bool isSimd = ((insn >> 26) & 1U) != 0U;
        const uint32_t rt = insn & 0x1FU;
        const int64_t simm19 = signExtend((insn >> 5) & 0x7FFFFU, 19) * 4;
        const uint64_t addr = static_cast<uint64_t>(static_cast<int64_t>(cpu.pc) + simm19);
        if (!isSimd) {
            if (opc == 0U) writeReg(rt, readPhysical(addr, 4, &cpu));
            else if (opc == 1U) writeReg(rt, readPhysical(addr, 8, &cpu));
            else if (opc == 2U) writeReg(rt, static_cast<uint64_t>(signExtend(readPhysical(addr, 4, &cpu), 32)));
            // opc == 3 is PRFM literal (prefetch -> no-op)
            cpu.pc = nextPc;
            return true;
        } else if (opc <= 2U) {
            if (opc == 0U) { // LDR Sn
                cpu.vLo[rt] = readPhysical(addr, 4, &cpu) & 0xFFFFFFFFULL;
                cpu.vHi[rt] = 0ULL;
            } else if (opc == 1U) { // LDR Dn
                cpu.vLo[rt] = readPhysical(addr, 8, &cpu);
                cpu.vHi[rt] = 0ULL;
            } else { // LDR Qn
                readPhysical128(addr, cpu.vLo[rt], cpu.vHi[rt], &cpu);
            }
            cpu.pc = nextPc;
            return true;
        }
    }

    // 10b. STP / LDP / LDPSW / STNP / LDNP (both V=0 GPR and V=1 SIMD/FP including 0x6d0a23e9 STP D9, D8)
    if ((insn & 0x3A000000U) == 0x28000000U) {
        const uint32_t opc = (insn >> 30) & 0x3U;
        const bool isSimd = ((insn >> 26) & 1U) != 0U;
        const uint32_t mode = (insn >> 23) & 0x3U; // 0=non-temporal, 1=post, 2=signed-off, 3=pre
        const bool isLoad = ((insn >> 22) & 1U) != 0U;
        const uint32_t rt2 = (insn >> 10) & 0x1FU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rt1 = insn & 0x1FU;

        if (opc <= 2U) {
            const uint8_t sizeBytes = isSimd
                ? static_cast<uint8_t>(4U << opc) // S=4, D=8, Q=16
                : static_cast<uint8_t>((opc == 2U) ? 8U : 4U);
            const int64_t simm7 = signExtend((insn >> 15) & 0x7FU, 7) * sizeBytes;
            const uint64_t base = readReg(rn, true);
            const uint64_t addr = (mode == 1U)
                ? base
                : static_cast<uint64_t>(static_cast<int64_t>(base) + simm7);

            if (!isSimd) {
                if (isLoad) {
                    uint64_t v1 = readPhysical(addr, sizeBytes, &cpu);
                    uint64_t v2 = readPhysical(addr + sizeBytes, sizeBytes, &cpu);
                    if (opc == 1U) { // LDPSW
                        v1 = static_cast<uint64_t>(signExtend(v1, 32));
                        v2 = static_cast<uint64_t>(signExtend(v2, 32));
                    }
                    writeReg(rt1, v1);
                    writeReg(rt2, v2);
                } else {
                    writePhysical(addr, readReg(rt1), sizeBytes, &cpu);
                    writePhysical(addr + sizeBytes, readReg(rt2), sizeBytes, &cpu);
                }
            } else {
                if (isLoad) {
                    if (sizeBytes == 16U) {
                        readPhysical128(addr, cpu.vLo[rt1], cpu.vHi[rt1], &cpu);
                        readPhysical128(addr + 16U, cpu.vLo[rt2], cpu.vHi[rt2], &cpu);
                    } else {
                        cpu.vLo[rt1] = readPhysical(addr, sizeBytes, &cpu);
                        cpu.vHi[rt1] = 0ULL;
                        cpu.vLo[rt2] = readPhysical(addr + sizeBytes, sizeBytes, &cpu);
                        cpu.vHi[rt2] = 0ULL;
                    }
                } else {
                    if (sizeBytes == 16U) {
                        writePhysical128(addr, cpu.vLo[rt1], cpu.vHi[rt1], &cpu);
                        writePhysical128(addr + 16U, cpu.vLo[rt2], cpu.vHi[rt2], &cpu);
                    } else {
                        writePhysical(addr, cpu.vLo[rt1], sizeBytes, &cpu);
                        writePhysical(addr + sizeBytes, cpu.vLo[rt2], sizeBytes, &cpu);
                    }
                }
            }
            if (mode == 1U || mode == 3U) {
                writeReg(rn, static_cast<uint64_t>(static_cast<int64_t>(base) + simm7), true);
            }
            cpu.pc = nextPc;
            return true;
        }
    }

    // 10c. Exclusives & Load-Acquire / Store-Release (LDXR, STXR, LDAXR, STLXR, LDAR, STLR)
    if ((insn & 0x3F000000U) == 0x08000000U) {
        const uint32_t sizeLog2 = (insn >> 30) & 0x3U;
        const uint8_t sizeBytes = static_cast<uint8_t>(1U << sizeLog2);
        const bool isLoad = ((insn >> 22) & 1U) != 0U;
        const bool isPair = ((insn >> 21) & 1U) != 0U;
        const bool isExcl = ((insn >> 23) & 1U) == 0U;
        const uint32_t rs = (insn >> 16) & 0x1FU;
        const uint32_t rt2 = (insn >> 10) & 0x1FU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rt = insn & 0x1FU;
        const uint64_t addr = readReg(rn, true);
        if (!isPair) {
            if (isLoad) {
                writeReg(rt, readPhysical(addr, sizeBytes, &cpu));
                if (isExcl) {
                    cpu.exclusiveValid = true;
                    cpu.exclusiveAddr = addr;
                }
            } else {
                if (isExcl) {
                    writePhysical(addr, readReg(rt), sizeBytes, &cpu);
                    cpu.exclusiveValid = false;
                    writeReg(rs, 0ULL); // 0 = exclusive store succeeded
                } else {
                    writePhysical(addr, readReg(rt), sizeBytes, &cpu);
                }
            }
            cpu.pc = nextPc;
            return true;
        } else if (sizeLog2 >= 2U) {
            if (isLoad) {
                writeReg(rt, readPhysical(addr, sizeBytes, &cpu));
                writeReg(rt2, readPhysical(addr + sizeBytes, sizeBytes, &cpu));
                cpu.exclusiveValid = true;
                cpu.exclusiveAddr = addr;
            } else {
                writePhysical(addr, readReg(rt), sizeBytes, &cpu);
                writePhysical(addr + sizeBytes, readReg(rt2), sizeBytes, &cpu);
                cpu.exclusiveValid = false;
                writeReg(rs, 0ULL);
            }
            cpu.pc = nextPc;
            return true;
        }
    }

    // Helper lambdas for single-register GPR & SIMD/FP Load/Store (NOTE: V bit 26 is explicitly masked!)
    auto performSingleLoadStoreGpr = [&](uint32_t sizeLog2, uint32_t opc, uint32_t rt, uint64_t addr) {
        if (sizeLog2 == 3U && opc == 2U) {
            return; // PRFM / PRFUM prefetch -> never touch registers
        }
        const uint8_t sizeBytes = static_cast<uint8_t>(1U << sizeLog2);
        const bool isStore = (opc == 0U);
        if (isStore) {
            writePhysical(addr, readReg(rt), sizeBytes, &cpu);
            return;
        }
        uint64_t val = readPhysical(addr, sizeBytes, &cpu);
        if (opc == 2U || opc == 3U) {
            if (sizeBytes == 1U) val = static_cast<uint64_t>(signExtend(val, 8));
            else if (sizeBytes == 2U) val = static_cast<uint64_t>(signExtend(val, 16));
            else if (sizeBytes == 4U) val = static_cast<uint64_t>(signExtend(val, 32));
            if (opc == 3U) val &= 0xFFFFFFFFULL;
        }
        writeReg(rt, val);
    };

    auto performSingleLoadStoreSimd = [&](uint32_t sizeLog2, uint32_t opc, uint32_t rt, uint64_t addr) -> bool {
        if (opc >= 2U && sizeLog2 != 0U) {
            return false;
        }
        const uint8_t sizeBytes = (opc >= 2U) ? 16U : static_cast<uint8_t>(1U << sizeLog2);
        const bool isLoad = (opc & 1U) != 0U;
        if (isLoad) {
            if (sizeBytes == 16U) {
                readPhysical128(addr, cpu.vLo[rt], cpu.vHi[rt], &cpu);
            } else {
                cpu.vLo[rt] = readPhysical(addr, sizeBytes, &cpu);
                cpu.vHi[rt] = 0ULL;
            }
        } else {
            if (sizeBytes == 16U) {
                writePhysical128(addr, cpu.vLo[rt], cpu.vHi[rt], &cpu);
            } else {
                writePhysical(addr, cpu.vLo[rt], sizeBytes, &cpu);
            }
        }
        return true;
    };

    // 11. Load/Store Unsigned Scaled Offset (GPR V=0: 0x39000000, SIMD V=1: 0x3D000000)
    if ((insn & 0x3B000000U) == 0x39000000U) {
        const bool isSimd = ((insn >> 26) & 1U) != 0U;
        const uint32_t sizeLog2 = (insn >> 30) & 0x3U;
        const uint32_t opc = (insn >> 22) & 0x3U;
        const uint64_t imm12 = (insn >> 10) & 0xFFFU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rt = insn & 0x1FU;
        const uint32_t scaleShift = (isSimd && opc >= 2U) ? 4U : sizeLog2;
        const uint64_t addr = readReg(rn, true) + (imm12 << scaleShift);
        if (!isSimd) {
            performSingleLoadStoreGpr(sizeLog2, opc, rt, addr);
            cpu.pc = nextPc;
            return true;
        } else if (performSingleLoadStoreSimd(sizeLog2, opc, rt, addr)) {
            cpu.pc = nextPc;
            return true;
        }
    }

    // 11b. Load/Store Register Offset (GPR V=0 / SIMD V=1)
    if ((insn & 0x3B200C00U) == 0x38200800U) {
        const bool isSimd = ((insn >> 26) & 1U) != 0U;
        const uint32_t sizeLog2 = (insn >> 30) & 0x3U;
        const uint32_t opc = (insn >> 22) & 0x3U;
        const uint32_t rm = (insn >> 16) & 0x1FU;
        const uint32_t option = (insn >> 13) & 0x7U;
        const bool shiftScale = ((insn >> 12) & 1U) != 0U;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rt = insn & 0x1FU;
        const uint32_t scaleShift = (isSimd && opc >= 2U) ? 4U : sizeLog2;
        const uint64_t offset = extendValue(readReg(rm), option, shiftScale ? scaleShift : 0U, true);
        const uint64_t addr = readReg(rn, true) + offset;
        if (!isSimd) {
            performSingleLoadStoreGpr(sizeLog2, opc, rt, addr);
            cpu.pc = nextPc;
            return true;
        } else if (performSingleLoadStoreSimd(sizeLog2, opc, rt, addr)) {
            cpu.pc = nextPc;
            return true;
        }
    }

    // 11c. Load/Store Pre-index & Post-index (GPR V=0 / SIMD V=1)
    if ((insn & 0x3B200C00U) == 0x38000400U || (insn & 0x3B200C00U) == 0x38000C00U) {
        const bool isSimd = ((insn >> 26) & 1U) != 0U;
        const uint32_t sizeLog2 = (insn >> 30) & 0x3U;
        const uint32_t opc = (insn >> 22) & 0x3U;
        const bool preIdx = ((insn >> 11) & 1U) != 0U;
        const int64_t simm9 = signExtend((insn >> 12) & 0x1FFU, 9);
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rt = insn & 0x1FU;
        const uint64_t base = readReg(rn, true);
        const uint64_t eff = preIdx ? static_cast<uint64_t>(static_cast<int64_t>(base) + simm9) : base;
        if (!isSimd) {
            performSingleLoadStoreGpr(sizeLog2, opc, rt, eff);
            writeReg(rn, static_cast<uint64_t>(static_cast<int64_t>(base) + simm9), true);
            cpu.pc = nextPc;
            return true;
        } else if (performSingleLoadStoreSimd(sizeLog2, opc, rt, eff)) {
            writeReg(rn, static_cast<uint64_t>(static_cast<int64_t>(base) + simm9), true);
            cpu.pc = nextPc;
            return true;
        }
    }

    // 11d. Unscaled LDUR / STUR / PRFUM & Unprivileged LDTR / STTR (GPR V=0 / SIMD V=1)
    if ((insn & 0x3B200C00U) == 0x38000000U ||
        (((insn >> 26) & 1U) == 0U && (insn & 0x3B200C00U) == 0x38000800U)) {
        const bool isSimd = ((insn >> 26) & 1U) != 0U;
        const uint32_t sizeLog2 = (insn >> 30) & 0x3U;
        const uint32_t opc = (insn >> 22) & 0x3U;
        const int64_t simm9 = signExtend((insn >> 12) & 0x1FFU, 9);
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rt = insn & 0x1FU;
        const uint64_t addr = static_cast<uint64_t>(static_cast<int64_t>(readReg(rn, true)) + simm9);
        if (!isSimd) {
            performSingleLoadStoreGpr(sizeLog2, opc, rt, addr);
            cpu.pc = nextPc;
            return true;
        } else if (performSingleLoadStoreSimd(sizeLog2, opc, rt, addr)) {
            cpu.pc = nextPc;
            return true;
        }
    }

    // 12a. AdvSIMD Modified Immediate: MOVI / MVNI / ORR imm / BIC imm (including MOVI Vd.16B/2D, #0)
    if ((insn & 0x9FF80C00U) == 0x0F000400U) {
        const bool q = ((insn >> 30) & 1U) != 0U;
        const uint32_t op = (insn >> 29) & 1U;
        const uint32_t abc = (insn >> 16) & 0x7U;
        const uint32_t cmode = (insn >> 12) & 0xFU;
        const uint32_t defgh = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;
        const uint64_t pattern = expandAdvSimdModImm64(op, cmode, (abc << 5) | defgh);
        if ((cmode & 0x1U) != 0U && cmode <= 11U) {
            // ORR / BIC immediate
            if (op == 0U) {
                cpu.vLo[rd] |= pattern;
                cpu.vHi[rd] = q ? (cpu.vHi[rd] | pattern) : 0ULL;
            } else {
                cpu.vLo[rd] &= ~pattern;
                cpu.vHi[rd] = q ? (cpu.vHi[rd] & ~pattern) : 0ULL;
            }
        } else {
            cpu.vLo[rd] = pattern;
            cpu.vHi[rd] = q ? pattern : 0ULL;
        }
        cpu.pc = nextPc;
        return true;
    }

    // 12b. AdvSIMD Three Same Bitwise: AND / BIC / ORR (MOV) / ORN / EOR / BSL / BIT / BIF
    if ((insn & 0x9F20FC00U) == 0x0E201C00U) {
        const bool q = ((insn >> 30) & 1U) != 0U;
        const uint32_t u = (insn >> 29) & 1U;
        const uint32_t size = (insn >> 22) & 0x3U;
        const uint32_t rm = (insn >> 16) & 0x1FU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;
        auto bitwiseVec = [&](uint64_t a, uint64_t b, uint64_t d) -> uint64_t {
            if (u == 0U) {
                if (size == 0U) return a & b;       // AND
                if (size == 1U) return a & ~b;      // BIC
                if (size == 2U) return a | b;       // ORR (MOV Vd, Vn)
                return a | ~b;                      // ORN
            }
            if (size == 0U) return a ^ b;           // EOR
            if (size == 1U) return (a & d) | (b & ~d); // BSL
            if (size == 2U) return d ^ ((a ^ d) & b);  // BIT
            return d ^ ((a ^ d) & ~b);              // BIF
        };
        cpu.vLo[rd] = bitwiseVec(cpu.vLo[rn], cpu.vLo[rm], cpu.vLo[rd]);
        cpu.vHi[rd] = q ? bitwiseVec(cpu.vHi[rn], cpu.vHi[rm], cpu.vHi[rd]) : 0ULL;
        cpu.pc = nextPc;
        return true;
    }

    // 12c. AdvSIMD Copy: DUP (general & element), INS (general & element), UMOV, SMOV
    if ((insn & 0x9FE08400U) == 0x0E000400U) {
        const bool q = ((insn >> 30) & 1U) != 0U;
        const uint32_t op = (insn >> 29) & 1U;
        const uint32_t imm5 = (insn >> 16) & 0x1FU;
        const uint32_t imm4 = (insn >> 11) & 0xFU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;

        if (imm5 != 0U) {
            const uint32_t esizeLog2 = static_cast<uint32_t>(__builtin_ctz(imm5));
            if (esizeLog2 <= 3U) {
                const uint32_t ebytes = 1U << esizeLog2;
                const uint32_t ebits = ebytes * 8U;
                const uint32_t idx = imm5 >> (esizeLog2 + 1U);
                const uint64_t mask = (ebits == 64U) ? ~0ULL : ((1ULL << ebits) - 1ULL);
                auto readElem = [&](uint32_t vreg, uint32_t elemIdx) -> uint64_t {
                    const uint32_t bitOff = elemIdx * ebits;
                    const uint64_t word = (bitOff >= 64U) ? cpu.vHi[vreg] : cpu.vLo[vreg];
                    return (word >> (bitOff & 63U)) & mask;
                };
                auto writeElem = [&](uint32_t vreg, uint32_t elemIdx, uint64_t val) {
                    const uint32_t bitOff = elemIdx * ebits;
                    uint64_t& word = (bitOff >= 64U) ? cpu.vHi[vreg] : cpu.vLo[vreg];
                    const uint32_t sh = bitOff & 63U;
                    word = (word & ~(mask << sh)) | ((val & mask) << sh);
                };

                if (op == 0U && imm4 == 0U) { // DUP Vd, Vn.T[idx]
                    const uint64_t v = readElem(rn, idx);
                    const uint32_t total = (q ? 16U : 8U) / ebytes;
                    cpu.vLo[rd] = 0ULL;
                    cpu.vHi[rd] = 0ULL;
                    for (uint32_t i = 0; i < total; ++i) writeElem(rd, i, v);
                    cpu.pc = nextPc;
                    return true;
                } else if (op == 0U && imm4 == 1U) { // DUP Vd, Rn
                    const uint64_t v = readReg(rn) & mask;
                    const uint32_t total = (q ? 16U : 8U) / ebytes;
                    cpu.vLo[rd] = 0ULL;
                    cpu.vHi[rd] = 0ULL;
                    for (uint32_t i = 0; i < total; ++i) writeElem(rd, i, v);
                    cpu.pc = nextPc;
                    return true;
                } else if (op == 0U && imm4 == 3U) { // INS Vd.T[idx], Rn
                    writeElem(rd, idx, readReg(rn) & mask);
                    cpu.pc = nextPc;
                    return true;
                } else if (op == 0U && (imm4 == 5U || imm4 == 7U)) { // SMOV / UMOV Rd, Vn.T[idx]
                    uint64_t v = readElem(rn, idx);
                    if (imm4 == 5U) {
                        v = static_cast<uint64_t>(signExtend(v, static_cast<int>(ebits)));
                        if (!q) v &= 0xFFFFFFFFULL;
                    }
                    writeReg(rd, v);
                    cpu.pc = nextPc;
                    return true;
                } else if (op == 1U) { // INS Vd.T[idx], Vn.T[srcIdx]
                    const uint32_t srcIdx = imm4 >> esizeLog2;
                    writeElem(rd, idx, readElem(rn, srcIdx));
                    cpu.pc = nextPc;
                    return true;
                }
            }
        }
    }

    // 12d. Scalar FP conversions/moves/arith: FMOV, FABS, FNEG, FSQRT, FCVT, FCSEL, SCVTF/UCVTF, FCVTZS/FCVTZU, FADD/FSUB/FMUL/FDIV, FCMP
    if ((insn & 0x5F200000U) == 0x1E200000U) {
        const bool sf = ((insn >> 31) & 1U) != 0U;
        const uint32_t ptype = (insn >> 22) & 0x3U; // 0=S (32-bit), 1=D (64-bit)
        const uint32_t rm = (insn >> 16) & 0x1FU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;

        // 1-source scalar FP: FMOV(0), FABS(1), FNEG(2), FSQRT(3), FCVT(4/5/7)
        if ((insn & 0x7F207C00U) == 0x1E204000U) {
            const uint32_t opc1 = (insn >> 15) & 0x3FU;
            bool handled1 = true;
            if (opc1 == 0U && ptype <= 1U) { // FMOV Vd, Vn
                cpu.vLo[rd] = (ptype == 0U) ? (cpu.vLo[rn] & 0xFFFFFFFFULL) : cpu.vLo[rn];
            } else if (opc1 == 1U && ptype <= 1U) { // FABS
                cpu.vLo[rd] = (ptype == 0U)
                    ? floatToBits(std::fabs(bitsToFloat(static_cast<uint32_t>(cpu.vLo[rn]))))
                    : doubleToBits(std::fabs(bitsToDouble(cpu.vLo[rn])));
            } else if (opc1 == 2U && ptype <= 1U) { // FNEG
                cpu.vLo[rd] = (ptype == 0U)
                    ? floatToBits(-bitsToFloat(static_cast<uint32_t>(cpu.vLo[rn])))
                    : doubleToBits(-bitsToDouble(cpu.vLo[rn]));
            } else if (opc1 == 3U && ptype <= 1U) { // FSQRT
                cpu.vLo[rd] = (ptype == 0U)
                    ? floatToBits(std::sqrt(bitsToFloat(static_cast<uint32_t>(cpu.vLo[rn]))))
                    : doubleToBits(std::sqrt(bitsToDouble(cpu.vLo[rn])));
            } else if (ptype == 0U && opc1 == 5U) { // FCVT Dd, Sn
                cpu.vLo[rd] = doubleToBits(static_cast<double>(bitsToFloat(static_cast<uint32_t>(cpu.vLo[rn]))));
            } else if (ptype == 1U && opc1 == 4U) { // FCVT Sd, Dn
                cpu.vLo[rd] = floatToBits(static_cast<float>(bitsToDouble(cpu.vLo[rn])));
            } else {
                handled1 = false;
            }
            if (handled1) {
                cpu.vHi[rd] = 0ULL;
                cpu.pc = nextPc;
                return true;
            }
        }
        if ((insn & 0x7F201C00U) == 0x1E201000U && (insn & 0x1FU) == rd) { // FMOV Vd, #imm
            const uint32_t imm8 = (insn >> 13) & 0xFFU;
            cpu.vLo[rd] = decodeFpImm64(imm8, ptype == 1U);
            cpu.vHi[rd] = 0ULL;
            cpu.pc = nextPc;
            return true;
        }
        // GPR <-> FP & int/float conversions (bits [28:24] == 11110, bit 21 == 1, bits [15:10] == 000000)
        if ((insn & 0x5F20FC00U) == 0x1E200000U) {
            const uint32_t rmode = (insn >> 19) & 0x3U;
            const uint32_t opcode = (insn >> 16) & 0x7U;
            if (ptype <= 1U && rmode == 0U && opcode == 6U) { // FMOV Rd, Vn
                writeReg(rd, sf ? cpu.vLo[rn] : (cpu.vLo[rn] & 0xFFFFFFFFULL));
                cpu.pc = nextPc;
                return true;
            }
            if (ptype <= 1U && rmode == 0U && opcode == 7U) { // FMOV Vd, Rn
                cpu.vLo[rd] = sf ? readReg(rn) : (readReg(rn) & 0xFFFFFFFFULL);
                cpu.vHi[rd] = 0ULL;
                cpu.pc = nextPc;
                return true;
            }
            if (ptype == 2U && sf && rmode == 1U && opcode == 6U) { // FMOV Xd, Vn.D[1]
                writeReg(rd, cpu.vHi[rn]);
                cpu.pc = nextPc;
                return true;
            }
            if (ptype == 2U && sf && rmode == 1U && opcode == 7U) { // FMOV Vd.D[1], Xn
                cpu.vHi[rd] = readReg(rn);
                cpu.pc = nextPc;
                return true;
            }
            if (ptype <= 1U && rmode == 0U && (opcode == 2U || opcode == 3U)) { // SCVTF / UCVTF
                const uint64_t src = sf ? readReg(rn) : (readReg(rn) & 0xFFFFFFFFULL);
                const bool isUnsigned = (opcode == 3U);
                if (ptype == 0U) {
                    const float f = isUnsigned
                        ? (sf ? static_cast<float>(src) : static_cast<float>(static_cast<uint32_t>(src)))
                        : (sf ? static_cast<float>(static_cast<int64_t>(src)) : static_cast<float>(static_cast<int32_t>(src)));
                    cpu.vLo[rd] = floatToBits(f);
                } else {
                    const double d = isUnsigned
                        ? (sf ? static_cast<double>(src) : static_cast<double>(static_cast<uint32_t>(src)))
                        : (sf ? static_cast<double>(static_cast<int64_t>(src)) : static_cast<double>(static_cast<int32_t>(src)));
                    cpu.vLo[rd] = doubleToBits(d);
                }
                cpu.vHi[rd] = 0ULL;
                cpu.pc = nextPc;
                return true;
            }
            if (ptype <= 1U && rmode == 3U && (opcode == 0U || opcode == 1U)) { // FCVTZS / FCVTZU
                const double d = (ptype == 0U)
                    ? static_cast<double>(bitsToFloat(static_cast<uint32_t>(cpu.vLo[rn])))
                    : bitsToDouble(cpu.vLo[rn]);
                uint64_t out = 0;
                if (opcode == 0U) {
                    out = sf ? static_cast<uint64_t>(static_cast<int64_t>(d))
                             : (static_cast<uint64_t>(static_cast<int32_t>(d)) & 0xFFFFFFFFULL);
                } else {
                    out = sf ? static_cast<uint64_t>(d)
                             : (static_cast<uint64_t>(static_cast<uint32_t>(d)) & 0xFFFFFFFFULL);
                }
                writeReg(rd, out);
                cpu.pc = nextPc;
                return true;
            }
        }
        // FCMP (bits [21]=1, [15:10]=001000, [4:3]=00)
        if ((insn & 0xFF20FC18U) == 0x1E202000U && ptype <= 1U) {
            const bool cmpZero = ((insn >> 3) & 1U) != 0U;
            const double a = (ptype == 0U) ? static_cast<double>(bitsToFloat(static_cast<uint32_t>(cpu.vLo[rn]))) : bitsToDouble(cpu.vLo[rn]);
            const double b = cmpZero ? 0.0 : ((ptype == 0U) ? static_cast<double>(bitsToFloat(static_cast<uint32_t>(cpu.vLo[rm]))) : bitsToDouble(cpu.vLo[rm]));
            if (std::isnan(a) || std::isnan(b)) cpu.nzcv = 0x30000000U; // Unordered: N=0,Z=0,C=1,V=1
            else if (a == b) cpu.nzcv = 0x60000000U;                    // Equal: Z=1,C=1
            else if (a < b) cpu.nzcv = 0x80000000U;                     // Less: N=1
            else cpu.nzcv = 0x20000000U;                                // Greater: C=1
            cpu.pc = nextPc;
            return true;
        }
        // FCSEL (bits [21]=1, [11:10]=11)
        if ((insn & 0xFF200C00U) == 0x1E200C00U && ptype <= 1U) {
            const uint32_t cond = (insn >> 12) & 0xFU;
            const uint64_t chosen = checkCondition(cond, cpu.nzcv) ? cpu.vLo[rn] : cpu.vLo[rm];
            cpu.vLo[rd] = (ptype == 0U) ? (chosen & 0xFFFFFFFFULL) : chosen;
            cpu.vHi[rd] = 0ULL;
            cpu.pc = nextPc;
            return true;
        }
        // Scalar FP 2-src: FMUL(0), FDIV(1), FADD(2), FSUB(3)
        if ((insn & 0xFF200C00U) == 0x1E200800U && ptype <= 1U) {
            const uint32_t fop = (insn >> 12) & 0xFU;
            if (fop <= 3U) {
                if (ptype == 0U) {
                    const float a = bitsToFloat(static_cast<uint32_t>(cpu.vLo[rn]));
                    const float b = bitsToFloat(static_cast<uint32_t>(cpu.vLo[rm]));
                    float r = 0.0f;
                    if (fop == 0U) r = a * b;
                    else if (fop == 1U) r = a / b;
                    else if (fop == 2U) r = a + b;
                    else r = a - b;
                    cpu.vLo[rd] = floatToBits(r);
                } else {
                    const double a = bitsToDouble(cpu.vLo[rn]);
                    const double b = bitsToDouble(cpu.vLo[rm]);
                    double r = 0.0;
                    if (fop == 0U) r = a * b;
                    else if (fop == 1U) r = a / b;
                    else if (fop == 2U) r = a + b;
                    else r = a - b;
                    cpu.vLo[rd] = doubleToBits(r);
                }
                cpu.vHi[rd] = 0ULL;
                cpu.pc = nextPc;
                return true;
            }
        }
    }

    // 12e. Scalar FP 3-src: FMADD / FMSUB / FNMADD / FNMSUB
    if ((insn & 0xFF000000U) == 0x1F000000U) {
        const uint32_t ptype = (insn >> 22) & 0x3U;
        if (ptype <= 1U) {
            const bool o1 = ((insn >> 21) & 1U) != 0U;
            const bool o0 = ((insn >> 15) & 1U) != 0U;
            const uint32_t rm = (insn >> 16) & 0x1FU;
            const uint32_t ra = (insn >> 10) & 0x1FU;
            const uint32_t rn = (insn >> 5) & 0x1FU;
            const uint32_t rd = insn & 0x1FU;
            if (ptype == 0U) {
                const float a = bitsToFloat(static_cast<uint32_t>(cpu.vLo[rn]));
                const float b = bitsToFloat(static_cast<uint32_t>(cpu.vLo[rm]));
                const float c = bitsToFloat(static_cast<uint32_t>(cpu.vLo[ra]));
                float res = o0 ? (c - a * b) : (c + a * b);
                if (o1) res = -res;
                cpu.vLo[rd] = floatToBits(res);
            } else {
                const double a = bitsToDouble(cpu.vLo[rn]);
                const double b = bitsToDouble(cpu.vLo[rm]);
                const double c = bitsToDouble(cpu.vLo[ra]);
                double res = o0 ? (c - a * b) : (c + a * b);
                if (o1) res = -res;
                cpu.vLo[rd] = doubleToBits(res);
            }
            cpu.vHi[rd] = 0ULL;
            cpu.pc = nextPc;
            return true;
        }
    }

    // Never silently skip unknown instructions as NOP! Record exact PC + opcode and halt cleanly.
    char buf[160];
    std::snprintf(buf, sizeof(buf),
                  "Unhandled ARM64 opcode 0x%08x at PC=0x%016llx",
                  insn, static_cast<unsigned long long>(cpu.pc));
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        unhandledOpcode_ = insn;
        unhandledOpcodePc_ = cpu.pc;
        haltReason_ = buf;
        lastError_ = buf;
    }
    DualLogger::instance().log(LogStream::UartKernel, std::string("[CPU0 HALT] ") + buf);
    outFatalStop = true;
    return false;
}

} // namespace iosvm
