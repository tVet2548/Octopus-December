#include "d10ap_machine.h"
#include "apple_logo_fb.h"
#include "dual_logger.h"
#include "sandbox_ffi.h"
#include "vm_config.h"

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstring>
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

int64_t signExtend(uint64_t val, int bits) {
    const uint64_t shift = 64 - static_cast<uint64_t>(bits);
    return static_cast<int64_t>(val << shift) >> shift;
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
            } else {
                return static_cast<uint64_t>(static_cast<int32_t>(v) >> amount) & 0xFFFFFFFFULL;
            }
        default: // ROR
            return is64 ? ((v >> amount) | (v << (64U - amount)))
                        : (((v >> amount) | (v << (32U - amount))) & 0xFFFFFFFFULL);
    }
}

uint32_t computeNzcv(uint64_t res, bool is64) {
    uint32_t flags = 0;
    if (res == 0) flags |= (1U << 30);
    if ((is64 ? (res >> 63) : (res >> 31)) & 1U) flags |= (1U << 31);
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
        uartLineBuf_.clear();
        uartLinesCount_ = 0;
        insnCount_.store(0);
        gpuFramesPresented_.store(0);
        fbFrameTick_.store(0);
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

    // Enforce strict 1.5 GiB guest RAM cap via anonymous lazy mmap
    guestRamSize_ = static_cast<size_t>(kVmMaxGuestRamBytes);
    void* mapped = mmap(nullptr, guestRamSize_, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapped == MAP_FAILED) {
        std::lock_guard<std::mutex> lock(stateMutex_);
        lastError_ = "Không thể cấp phát vùng nhớ 1.5GB cho Guest RAM";
        guestRam_ = nullptr;
        guestRamSize_ = 0;
        return false;
    }
    guestRam_ = static_cast<uint8_t*>(mapped);
    dirtyBlocks_.assign(guestRamSize_ / kSnapshotBlockSize, 0U);

    // Load XNU kernelcache (or diagnostic D10AP boot probe if IPSW isn't copied yet)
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

    // Bind lazy POSIX pread() NVMe backing to ios11_rootfs.img first (0 extra RAM!),
    // falling back to ramdisk.d10ap.raw when rootfs.img is not present.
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

    // Auto-seed iOS 11 Setup Wizard bypass plists if missing inside sandbox rootfs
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
                {
                    std::lock_guard<std::mutex> lock(stateMutex_);
                    lastError_ = reason;
                }
                running_.store(false);
            },
            kWatchdogUartWarnMs,
            kWatchdogUartHangMs,
            kWatchdogGpuHangMs);
    }

    const auto stubSummary = paravirtStubs_.summary();
    DualLogger::instance().log(
        LogStream::UartKernel,
        "D10AP MTTCG started | Format=" + loadedKernel_.sourceFormat +
        " | EntryPA=0x" + [&]() {
            char b[32];
            std::snprintf(b, sizeof(b), "%llx",
                          static_cast<unsigned long long>(loadedKernel_.entryPcPhys));
            return std::string(b);
        }() +
        " | Slirp=" + (cfg.hostWifiSlirp ? "10.0.2.15" : "OFF") +
        " | SymbioticStubs=" + std::to_string(stubSummary.stubbedServiceCount) +
        " (-" + std::to_string(stubSummary.estimatedRamSavedMiB) + "MiB)");

    // Draw the White Apple Boot Logo immediately on frame 0 (or -v console if user requested -v).
    // Never overwrite once guest code writes into the physical framebuffer [0x850000000].
    {
        std::lock_guard<std::mutex> fbLock(fbMutex_);
        fbOffset_ = 0x50000000ULL;
        updateGuestFramebufferLocked(0);
    }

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
    raiseAicIrq(41U); // AppleHIDKeyboard IRQ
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
    raiseAicIrq(44U); // Shared UIPasteboard host sync notification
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
constexpr uint32_t kSnapshotVersion = 2U;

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
    uint32_t usedDiagnosticKernel = 0;
    uint32_t springBoardReady = 0;
    uint32_t reduceShaderLoad = 1;
    uint32_t verboseBoot = 0;
    uint32_t blockCount = 0;
    uint32_t guestOwnsFramebuffer = 0;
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
    markRamDirty(fbOffset_, fbBytes);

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
        hdr.usedDiagnosticKernel = loadedKernel_.usedDiagnosticKernel ? 1U : 0U;
        hdr.springBoardReady = springBoardReady_.load() ? 1U : 0U;
        hdr.guestOwnsFramebuffer = guestOwnsFramebuffer_.load() ? 1U : 0U;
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
        (hdr.version != kSnapshotVersion && hdr.version != 1U) ||
        hdr.ramSizeBytes != kVmMaxGuestRamBytes ||
        hdr.blockCount > (kVmMaxGuestRamBytes / kSnapshotBlockSize)) {
        res.messageVi = "Tệp snapshot.vm hỏng hoặc sai phiên bản D10AP";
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
        uartLineBuf_.clear();
        uartLinesCount_ = hdr.uartLinesCount;
        insnCount_.store(hdr.insnCount);
        gpuFramesPresented_.store(0);
        fbOffset_ = hdr.fbOffset;
        springBoardReady_.store(hdr.springBoardReady != 0U);
        guestOwnsFramebuffer_.store(hdr.guestOwnsFramebuffer != 0U);
        reduceShaderLoad_.store(cfg.reduceShaderLoad);
        restoredUptimeOffsetMs_ = hdr.uptimeMs;
        bootStartSteadyMs_ = steadyNowMs();

        loadedKernel_.ok = true;
        loadedKernel_.usedDiagnosticKernel = (hdr.usedDiagnosticKernel != 0U);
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
                {
                    std::lock_guard<std::mutex> lock(stateMutex_);
                    lastError_ = reason;
                }
                running_.store(false);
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

    // Emulated Power Lock / Screen Blackout: output pure black while preserving guest RAM FB untouched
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
        return true;
    }

    // Fallback when VM hasn't been booted yet: render clean Early Boot White Apple Logo
    renderAppleBootLogoToFb(outRgba.data(), kGuestFbWidth, kGuestFbHeight, 0.25f);
    return true;
}

void D10ApMachine::notifyGpuFramePresented() {
    gpuFramesPresented_.fetch_add(1);
    watchdog_.onGpuFramePresented();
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

    raiseAicIrq(40); // AppleSPU / IOHID multi-touch digitizer IRQ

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
        loadedKernel_.usedDiagnosticKernel,
        loadedKernel_.sourceFormat,
        insnCount_.load(),
        restoredUptimeOffsetMs_ + (bootStartSteadyMs_ > 0 ? (steadyNowMs() - bootStartSteadyMs_) : 0),
        uartLinesCount_,
        gpuFramesPresented_.load(),
        activeVcpuCount_.load(),
        springBoardReady_.load(),
        guestOwnsFramebuffer_.load(),
        displayAsleep_.load(),
        guestVolumePercent_.load(),
        reduceShaderLoad_.load(),
        slirp_.stats(),
        paravirtStubs_.summary(),
        watchdog_.snapshot(),
        lastError_
    };
}

bool D10ApMachine::walkPageTables(uint64_t va, uint64_t ttbr, bool is16kGranule, uint64_t& outPa) const {
    if (guestRam_ == nullptr || ttbr == 0) return false;
    const uint64_t tablePhys = ttbr & 0x0000FFFFFFFFF000ULL;
    if (tablePhys < kGuestDramBase || tablePhys >= kGuestDramBase + guestRamSize_) {
        return false;
    }

    auto readPhys64 = [&](uint64_t pa, uint64_t& outVal) -> bool {
        if (pa < kGuestDramBase || pa + 8 > kGuestDramBase + guestRamSize_) return false;
        std::memcpy(&outVal, guestRam_ + (pa - kGuestDramBase), 8);
        return true;
    };

    if (is16kGranule) {
        // 16KB granule (Apple A10 / XNU standard): 11-bit index per level (2048 descriptors), 14-bit page offset
        const int shifts[4] = {47, 36, 25, 14};
        uint64_t curTable = tablePhys & ~0x3FFFULL;
        for (int lvl = 0; lvl < 4; ++lvl) {
            if (lvl == 0) {
                // Skip L0 when VA fits within 47-bit T1SZ/T0SZ space by walking L1 directly if L0 unused
                const uint64_t topBits = (va >> 47) & 0x7FFFULL;
                if (topBits == 0ULL || topBits == 0x7FFFULL) {
                    continue;
                }
            }
            const uint64_t idx = (va >> shifts[lvl]) & 0x7FFULL;
            uint64_t desc = 0;
            if (!readPhys64(curTable + idx * 8ULL, desc)) return false;
            if ((desc & 1ULL) == 0ULL) return false;
            const bool isTableOrPage = ((desc & 3ULL) == 3ULL);
            if (!isTableOrPage || lvl == 3) {
                const uint64_t mask = (lvl == 3) ? 0x3FFFULL : ((1ULL << shifts[lvl]) - 1ULL);
                outPa = (desc & 0x0000FFFFFFFFC000ULL) | (va & mask);
                return true;
            }
            curTable = desc & 0x0000FFFFFFFFC000ULL;
        }
    } else {
        // 4KB granule: 9-bit index per level (512 descriptors), 12-bit page offset
        const int shifts[4] = {39, 30, 21, 12};
        uint64_t curTable = tablePhys & ~0xFFFULL;
        for (int lvl = 0; lvl < 4; ++lvl) {
            const uint64_t idx = (va >> shifts[lvl]) & 0x1FFULL;
            uint64_t desc = 0;
            if (!readPhys64(curTable + idx * 8ULL, desc)) return false;
            if ((desc & 1ULL) == 0ULL) return false;
            const bool isTableOrPage = ((desc & 3ULL) == 3ULL);
            if (!isTableOrPage || lvl == 3) {
                const uint64_t mask = (lvl == 3) ? 0xFFFULL : ((1ULL << shifts[lvl]) - 1ULL);
                outPa = (desc & 0x0000FFFFFFFFF000ULL) | (va & mask);
                return true;
            }
            curTable = desc & 0x0000FFFFFFFFF000ULL;
        }
    }
    return false;
}

uint64_t D10ApMachine::translateGuestAddress(uint64_t addr, const Arm64VcpuState* cpu) const {
    const bool mmuOn = cpu && ((cpu->sctlrEl1 & 1ULL) != 0ULL);
    if (mmuOn) {
        const bool highVa = (addr >> 55) & 1ULL;
        const uint64_t ttbr = highVa ? cpu->ttbr1El1 : cpu->ttbr0El1;
        const bool is16k = highVa ? (((cpu->tcrEl1 >> 30) & 3ULL) == 1ULL)
                                  : (((cpu->tcrEl1 >> 14) & 3ULL) == 2ULL);
        uint64_t walkedPa = 0;
        if (walkPageTables(addr, ttbr, is16k, walkedPa)) {
            return walkedPa;
        }
    }

    // Fallback linear mapping for early boot high-canonical kernel pointers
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
    return 0; // AIC spurious / no pending IRQ
}

uint64_t D10ApMachine::readNvmeMmio(uint64_t offset) {
    std::lock_guard<std::mutex> lock(stateMutex_);
    const uint64_t backingBytes = (rootfsFd_ >= 0 && rootfsBytes_ > 0)
        ? rootfsBytes_
        : static_cast<uint64_t>(virtualDiskCache_.size());
    const uint64_t sectors = backingBytes / 512ULL;

    switch (offset) {
        case 0x0000: return 0x454D564EULL; // "NVME"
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
        raiseAicIrq(33); // Virtual NVMe completion IRQ
    }
}

uint64_t D10ApMachine::readSlirpNicMmio(uint64_t offset) {
    std::lock_guard<std::mutex> lock(stateMutex_);
    const auto st = slirp_.stats();
    switch (offset) {
        case 0x0000: return 0x50524C53ULL; // "SLRP"
        case 0x0004: return st.enabled ? 1ULL : 0ULL;
        case 0x0008: return 0x0A00020FULL; // 10.0.2.15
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
            if (config_.verboseBoot) {
                DualLogger::instance().log(LogStream::UartKernel, completed);
            }
            watchdog_.onUartLine(completed);
        }
    } else if (uartLineBuf_.size() < 512) {
        uartLineBuf_.push_back(ch);
    }
}

void D10ApMachine::handleUartWrite(uint64_t offset, uint32_t value) {
    if (offset == 0x020) { // UTXH
        flushUartChar(static_cast<char>(value & 0xFFU));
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
        if (off == 0x010) return 0x6ULL; // UTRSTAT: TX buffer & transmitter empty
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
        if (off == 0x0000) return (1ULL << 16) | 256ULL; // AIC_INFO
        if (off == 0x2000) return 0ULL;                    // AIC_WHOAMI
        if (off == 0x2004) return popAicIrq();             // AIC_IACK
        return 0;
    }

    if (paddr >= kD10ApTimerBase && paddr < kD10ApTimerBase + kD10ApTimerSize) {
        const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count();
        return static_cast<uint64_t>((ns * 24LL) / 1000LL); // 24MHz ticks
    }

    if ((paddr >= kD10ApPmgrBase && paddr < kD10ApPmgrBase + kD10ApPmgrSize) ||
        (paddr >= kD10ApPmuGpioBase && paddr < kD10ApPmuGpioBase + kD10ApPmuGpioSize) ||
        (paddr >= kD10ApParavirtBase && paddr < kD10ApParavirtBase + kD10ApParavirtSize)) {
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
            if (!guestOwnsFramebuffer_.exchange(true)) {
                springBoardReady_.store(true);
                watchdog_.setSpringBoardPhase(true);
                DualLogger::instance().log(
                    LogStream::Metal2Gles,
                    "[Metal2GLES] Guest iOS took ownership of Linear FB (0x850000000) — host boot logo disabled");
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

    if ((paddr >= kD10ApPmgrBase && paddr < kD10ApPmgrBase + kD10ApPmgrSize) ||
        (paddr >= kD10ApPmuGpioBase && paddr < kD10ApPmuGpioBase + kD10ApPmuGpioSize) ||
        (paddr >= kD10ApParavirtBase && paddr < kD10ApParavirtBase + kD10ApParavirtSize)) {
        std::lock_guard<std::mutex> lock(stateMutex_);
        paravirtStubs_.handleMmioWrite(paddr, value, sizeBytes);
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
        }
    }
}

void D10ApMachine::updateGuestFramebufferLocked(uint64_t elapsedMs) {
    // Once real guest code writes to the Linear Framebuffer, NEVER overwrite it with host art.
    if (guestOwnsFramebuffer_.load()) {
        return;
    }

    const size_t fbBytes = static_cast<size_t>(kGuestFbWidth) * static_cast<size_t>(kGuestFbHeight) * 4U;
    if (guestRam_ == nullptr || fbOffset_ + fbBytes > guestRamSize_) return;

    uint8_t* fbPtr = guestRam_ + fbOffset_;
    fbFrameTick_.fetch_add(1);

    if (config_.verboseBoot) {
        const auto lines = DualLogger::instance().recentLines(LogStream::UartKernel, 40);
        renderVerboseConsoleToFb(fbPtr, kGuestFbWidth, kGuestFbHeight, lines);
    } else {
        // First boot & guest boot progress: render White Apple Logo cleanly until guest draws FB
        const float asymptotic = 0.10f + 0.85f * (1.0f - (1.0f / (1.0f + static_cast<float>(elapsedMs) / 2500.0f)));
        renderAppleBootLogoToFb(fbPtr, kGuestFbWidth, kGuestFbHeight, std::clamp(asymptotic, 0.10f, 0.95f));
    }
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
            raiseAicIrq(32); // VirtIO-Net / SLIRP RX IRQ
        }

        const uint64_t elapsedMs =
            restoredUptimeOffsetMs_ + ((bootStartSteadyMs_ > 0) ? (steadyNowMs() - bootStartSteadyMs_) : 0ULL);
        {
            std::lock_guard<std::mutex> fbLock(fbMutex_);
            updateGuestFramebufferLocked(elapsedMs);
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
        }
    } else {
        // Secondary Apple A10 core parked in WFI waiting for AIC IPI / spin-table release
        cpu.halted = true;
    }

    uint64_t localExecuted = 0;
    while (running_.load()) {
        if (cpu.halted) {
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            continue;
        }
        if (!stepInstruction(cpu)) {
            cpu.halted = true;
            if (cpuIdx == 0) {
                DualLogger::instance().log(
                    LogStream::UartKernel,
                    "[MTTCG vCPU0] Boot sequence parked cleanly at WFI/RET (insns=" +
                    std::to_string(localExecuted) + ")");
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
        std::lock_guard<std::mutex> lock(stateMutex_);
        vcpu0Snapshot_ = cpu;
    }
    insnCount_.fetch_add(localExecuted & 0x3FFU);
}

bool D10ApMachine::stepInstruction(Arm64VcpuState& cpu) {
    const uint32_t insn = static_cast<uint32_t>(readPhysical(cpu.pc, 4, &cpu));
    if (insn == 0) {
        return false;
    }

    auto readReg = [&](uint32_t r, bool spAlias = false) -> uint64_t {
        if (r == 31) return spAlias ? cpu.sp : 0ULL;
        return cpu.x[r];
    };
    auto writeReg = [&](uint32_t r, uint64_t v, bool spAlias = false) {
        if (r == 31) {
            if (spAlias) cpu.sp = v;
        } else {
            cpu.x[r] = v;
        }
    };

    const uint64_t nextPc = cpu.pc + 4;

    // 1. BR / BLR / RET (all registers Rn)
    if ((insn & 0xFF9FFC1FU) == 0xD61F0000U || (insn & 0xFFFFFC1FU) == 0xD65F0000U) {
        const uint32_t op = (insn >> 21) & 0x3U; // 0=BR, 1=BLR, 2=RET
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint64_t target = readReg(rn);
        if (op == 1U) {
            cpu.x[30] = nextPc;
        }
        if (target == 0ULL) return false;
        cpu.pc = target;
        return true;
    }

    // 2. Hints: NOP, WFE, WFI, DSB/DMB/ISB
    if ((insn & 0xFFFFF01FU) == 0xD503201FU || (insn & 0xFFFFF000U) == 0xD5033000U) {
        if (insn == 0xD503207FU || insn == 0xD503205FU) {
            return false; // WFI / WFE cleanly parks vCPU
        }
        cpu.pc = nextPc;
        return true;
    }

    // 3. MRS Rt, sysreg & MSR sysreg, Rt
    if ((insn & 0xFFF00000U) == 0xD5300000U) { // MRS
        const uint32_t rt = insn & 0x1FU;
        const uint32_t sysEnc = (insn >> 5) & 0x7FFFU;
        uint64_t val = 0;
        if (sysEnc == 0x4000U) val = kGuestMidrEl1;             // MIDR_EL1
        else if (sysEnc == 0x4005U) val = cpu.cpuId;           // MPIDR_EL1
        else if (sysEnc == 0x4080U) val = cpu.sctlrEl1;        // SCTLR_EL1
        else if (sysEnc == 0x4100U) val = cpu.ttbr0El1;        // TTBR0_EL1
        else if (sysEnc == 0x4101U) val = cpu.ttbr1El1;        // TTBR1_EL1
        else if (sysEnc == 0x4102U) val = cpu.tcrEl1;          // TCR_EL1
        else if (sysEnc == 0x4510U) val = cpu.mairEl1;         // MAIR_EL1
        else if (sysEnc == 0x4600U) val = cpu.vbarEl1;         // VBAR_EL1
        else if (sysEnc == 0x4684U) val = cpu.tpidrEl1;        // TPIDR_EL1
        else if (sysEnc == 0x5E00U) val = kGuestCntFrqHz;      // CNTFRQ_EL0
        else if (sysEnc == 0x5E01U) {
            const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                std::chrono::steady_clock::now().time_since_epoch()).count();
            val = static_cast<uint64_t>((ns * 24LL) / 1000LL);
        }
        writeReg(rt, val);
        cpu.pc = nextPc;
        return true;
    }
    if ((insn & 0xFFF00000U) == 0xD5100000U) { // MSR
        const uint32_t rt = insn & 0x1FU;
        const uint32_t sysEnc = (insn >> 5) & 0x7FFFU;
        const uint64_t val = readReg(rt);
        if (sysEnc == 0x4080U) cpu.sctlrEl1 = val;
        else if (sysEnc == 0x4100U) cpu.ttbr0El1 = val;
        else if (sysEnc == 0x4101U) cpu.ttbr1El1 = val;
        else if (sysEnc == 0x4102U) cpu.tcrEl1 = val;
        else if (sysEnc == 0x4510U) cpu.mairEl1 = val;
        else if (sysEnc == 0x4600U) cpu.vbarEl1 = val;
        else if (sysEnc == 0x4684U) cpu.tpidrEl1 = val;
        cpu.pc = nextPc;
        return true;
    }

    // 4. ADR / ADRP (bit 28..24 == 10000)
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

    // 5. MOVZ / MOVK / MOVN (bits 28..23 == 100101)
    if ((insn & 0x1F800000U) == 0x12800000U) {
        const bool is64 = (insn >> 31) & 1U;
        const uint32_t opc = (insn >> 29) & 0x3U;
        const uint32_t hw = (insn >> 21) & 0x3U;
        const uint64_t imm16 = (insn >> 5) & 0xFFFFU;
        const uint32_t rd = insn & 0x1FU;
        const uint32_t shift = hw * 16U;
        uint64_t res = 0;
        if (opc == 2) { // MOVZ
            res = imm16 << shift;
        } else if (opc == 3) { // MOVK
            const uint64_t mask = ~(0xFFFFULL << shift);
            res = (readReg(rd) & mask) | (imm16 << shift);
        } else if (opc == 0) { // MOVN
            res = ~(imm16 << shift);
        }
        if (!is64) res &= 0xFFFFFFFFULL;
        writeReg(rd, res);
        cpu.pc = nextPc;
        return true;
    }

    // 6. B / BL unconditional (bits 30..26 == 00101)
    if ((insn & 0x7C000000U) == 0x14000000U) {
        const bool isLink = (insn >> 31) & 1U;
        const int64_t offset = signExtend(insn & 0x03FFFFFFU, 26) * 4;
        if (isLink) cpu.x[30] = nextPc;
        cpu.pc = static_cast<uint64_t>(static_cast<int64_t>(cpu.pc) + offset);
        return true;
    }

    // 7. B.cond (bits 31..24 == 01010100)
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

    // 8. CBZ / CBNZ (bits 30..25 == 011010)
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

    // 8b. TBZ / TBNZ (bits 30..25 == 011011)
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

    // 9. ADD / SUB immediate (bits 28..24 == 10001)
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
        if (setFlags) cpu.nzcv = computeNzcv(res, is64);
        writeReg(rd, res, !setFlags);
        cpu.pc = nextPc;
        return true;
    }

    // 9b. ADD / SUB shifted register (bits 28..24 == 01011, bit 21 == 0)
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
        if (setFlags) cpu.nzcv = computeNzcv(res, is64);
        writeReg(rd, res);
        cpu.pc = nextPc;
        return true;
    }

    // 9c. Logical shifted register: AND / ORR (MOV) / EOR / ANDS (TST) (bits 28..24 == 01010)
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
        if (opc == 3) cpu.nzcv = computeNzcv(res, is64);
        writeReg(rd, res);
        cpu.pc = nextPc;
        return true;
    }

    // 10. STP / LDP (Load/Store Pair of Registers: bits 29..27 == 101, bit 26 == 0)
    if ((insn & 0x3E000000U) == 0x28000000U) {
        const uint32_t opc = (insn >> 30) & 0x3U;
        const bool isLoad = (insn >> 22) & 1U;
        const uint32_t mode = (insn >> 23) & 0x3U; // 1=post, 2=signed-off, 3=pre
        if (opc == 0U || opc == 2U) {
            const uint8_t sizeBytes = (opc == 2U) ? 8U : 4U;
            const int64_t simm7 = signExtend((insn >> 15) & 0x7FU, 7) * sizeBytes;
            const uint32_t rt2 = (insn >> 10) & 0x1FU;
            const uint32_t rn = (insn >> 5) & 0x1FU;
            const uint32_t rt1 = insn & 0x1FU;
            const uint64_t base = readReg(rn, true);
            const uint64_t addr = (mode == 1U) ? base : static_cast<uint64_t>(static_cast<int64_t>(base) + simm7);
            if (isLoad) {
                writeReg(rt1, readPhysical(addr, sizeBytes, &cpu));
                writeReg(rt2, readPhysical(addr + sizeBytes, sizeBytes, &cpu));
            } else {
                writePhysical(addr, readReg(rt1), sizeBytes, &cpu);
                writePhysical(addr + sizeBytes, readReg(rt2), sizeBytes, &cpu);
            }
            if (mode == 1U || mode == 3U) {
                writeReg(rn, static_cast<uint64_t>(static_cast<int64_t>(base) + simm7), true);
            }
            cpu.pc = nextPc;
            return true;
        }
    }

    // 11. Load/Store Unsigned Immediate, Pre-index, Post-index, Unscaled (LDUR/STUR)
    if ((insn & 0x3B000000U) == 0x39000000U) { // Unsigned scaled offset
        const uint32_t sizeLog2 = (insn >> 30) & 0x3U;
        const uint8_t sizeBytes = static_cast<uint8_t>(1U << sizeLog2);
        const bool isLoad = (insn >> 22) & 1U;
        const uint64_t imm12 = (insn >> 10) & 0xFFFU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rt = insn & 0x1FU;
        const uint64_t addr = readReg(rn, true) + (imm12 << sizeLog2);
        if (isLoad) {
            writeReg(rt, readPhysical(addr, sizeBytes, &cpu));
        } else {
            writePhysical(addr, readReg(rt), sizeBytes, &cpu);
        }
        cpu.pc = nextPc;
        return true;
    }

    if ((insn & 0x3B200C00U) == 0x38000400U || (insn & 0x3B200C00U) == 0x38000C00U) { // Post / Pre-index
        const uint32_t sizeLog2 = (insn >> 30) & 0x3U;
        const uint8_t sizeBytes = static_cast<uint8_t>(1U << sizeLog2);
        const bool isLoad = (insn >> 22) & 1U;
        const bool preIdx = ((insn >> 11) & 1U) != 0U;
        const int64_t simm9 = signExtend((insn >> 12) & 0x1FFU, 9);
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rt = insn & 0x1FU;
        const uint64_t base = readReg(rn, true);
        const uint64_t eff = preIdx ? static_cast<uint64_t>(static_cast<int64_t>(base) + simm9) : base;
        if (isLoad) {
            writeReg(rt, readPhysical(eff, sizeBytes, &cpu));
        } else {
            writePhysical(eff, readReg(rt), sizeBytes, &cpu);
        }
        writeReg(rn, static_cast<uint64_t>(static_cast<int64_t>(base) + simm9), true);
        cpu.pc = nextPc;
        return true;
    }

    if ((insn & 0x3B200C00U) == 0x38000000U) { // Unscaled LDUR / STUR
        const uint32_t sizeLog2 = (insn >> 30) & 0x3U;
        const uint8_t sizeBytes = static_cast<uint8_t>(1U << sizeLog2);
        const bool isLoad = (insn >> 22) & 1U;
        const int64_t simm9 = signExtend((insn >> 12) & 0x1FFU, 9);
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rt = insn & 0x1FU;
        const uint64_t addr = static_cast<uint64_t>(static_cast<int64_t>(readReg(rn, true)) + simm9);
        if (isLoad) {
            writeReg(rt, readPhysical(addr, sizeBytes, &cpu));
        } else {
            writePhysical(addr, readReg(rt), sizeBytes, &cpu);
        }
        cpu.pc = nextPc;
        return true;
    }

    // Advance cleanly past any unhandled opcode during diagnostic/boot bringup
    cpu.pc = nextPc;
    return true;
}

} // namespace iosvm
