#pragma once

#include "slirp_net.h"
#include "touch_mapper.h"
#include "watchdog.h"
#include "xnu_loader.h"

#include <array>
#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace iosvm {

struct VmBootConfig {
    std::string sandboxRoot;
    bool verboseBoot = true;
    bool hostWifiSlirp = true;
    bool dummyStubsEnabled = true;
    bool watchdogAutoAbort30s = true;
    bool safeMode = false;
    bool reduceShaderLoad = true;
    uint32_t vcpuCount = 2;
};

struct VmRuntimeStatus {
    bool running = false;
    bool usedDiagnosticKernel = false;
    std::string sourceFormat;
    uint64_t instructionsExecuted = 0;
    uint64_t uptimeMs = 0;
    uint64_t uartLinesEmitted = 0;
    uint64_t gpuFramesPresented = 0;
    uint32_t vcpuThreads = 0;
    bool springBoardReady = false;
    bool blurStubbedActive = true;
    SlirpStats slirp;
    WatchdogSnapshot watchdog;
    std::string lastError;
};

struct SnapshotResult {
    bool ok = false;
    uint64_t fileBytes = 0;
    uint32_t dirtyBlocks = 0;
    uint64_t elapsedMs = 0;
    std::string messageVi;
};

class D10ApMachine {
public:
    D10ApMachine() = default;
    ~D10ApMachine();

    D10ApMachine(const D10ApMachine&) = delete;
    D10ApMachine& operator=(const D10ApMachine&) = delete;

    bool start(const VmBootConfig& cfg);
    void stop();

    void sendVirtualKey(const std::string& keyName);
    void sendTextInput(const std::string& utf8Text);
    bool syncClipboardFromAndroid(const std::string& utf8Text);
    std::string readGuestClipboard();
    bool runSlirpProbe(std::string& outSummary);

    SnapshotResult saveSnapshot(const std::string& snapshotPath);
    SnapshotResult loadSnapshot(const std::string& snapshotPath, const VmBootConfig& cfg);

    void setReduceShaderLoad(bool reduce);
    bool copyGuestFramebuffer(std::vector<uint8_t>& outRgba);
    void notifyGpuFramePresented();
    void dispatchGuestTouches(const std::vector<MappedTouchPoint>& points);

    VmRuntimeStatus status() const;

private:
    struct Arm64VcpuState {
        uint32_t cpuId = 0;
        std::array<uint64_t, 31> x{}; // x0..x30 (x29=FP, x30=LR)
        uint64_t sp = 0;
        uint64_t pc = 0;
        uint32_t nzcv = 0; // bit 31=N, 30=Z, 29=C, 28=V
        uint64_t tpidrEl1 = 0;
        bool halted = false;
    };

    struct AicState {
        std::array<uint32_t, 8> irqPending{};
        std::array<uint32_t, 8> irqMask{};
    };

    void runCpuLoop(uint32_t cpuIdx);
    void runNetworkPollLoop();
    void updateGuestFramebufferLocked(uint64_t elapsedMs);
    bool stepInstruction(Arm64VcpuState& cpu);

    uint64_t readPhysical(uint64_t paddr, uint8_t sizeBytes);
    void writePhysical(uint64_t paddr, uint64_t value, uint8_t sizeBytes);
    uint64_t translateGuestAddress(uint64_t addr) const;

    void handleUartWrite(uint64_t offset, uint32_t value);
    void flushUartChar(char ch);
    void raiseAicIrq(uint32_t irqNum);
    uint32_t popAicIrq();
    void markRamDirty(uint64_t offsetBytes, size_t lenBytes);

    static constexpr uint32_t kSnapshotBlockSize = 65536U; // 64 KiB sparse pages

    mutable std::mutex stateMutex_;
    mutable std::mutex fbMutex_;
    std::atomic<bool> running_{false};
    VmBootConfig config_{};
    LoadedXnuImage loadedKernel_{};

    uint8_t* guestRam_ = nullptr;
    size_t guestRamSize_ = 0;
    uint64_t fbOffset_ = 0x50000000ULL;
    std::vector<uint8_t> dirtyBlocks_;
    std::vector<uint8_t> virtualDiskCache_;
    Arm64VcpuState vcpu0Snapshot_{};

    AicState aic_{};
    std::string uartLineBuf_;
    std::string guestClipboardCache_;
    uint64_t uartLinesCount_ = 0;
    uint64_t bootStartSteadyMs_ = 0;
    uint64_t restoredUptimeOffsetMs_ = 0;
    uint64_t lastTouchLogMs_ = 0;
    std::atomic<uint64_t> insnCount_{0};
    std::atomic<uint64_t> gpuFramesPresented_{0};
    std::atomic<uint64_t> fbFrameTick_{0};
    std::atomic<uint32_t> activeVcpuCount_{0};
    std::atomic<bool> springBoardReady_{false};
    std::atomic<bool> reduceShaderLoad_{true};
    std::string lastError_;

    std::vector<std::thread> vcpuWorkers_;
    std::thread netWorker_;
    SlirpEngine slirp_;
    VmWatchdog watchdog_;
};

} // namespace iosvm
