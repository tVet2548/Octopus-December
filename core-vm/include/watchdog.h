#pragma once

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <thread>

namespace iosvm {

enum class WatchdogState : int32_t {
    Idle = 0,
    BootMonitoring = 1,
    UartIoWarning = 2,
    KernelHangDetected = 3,
    GpuStallDetected = 4,
    KernelPanicSafeMode = 5,
    SpringBoardActive = 6
};

struct WatchdogSnapshot {
    WatchdogState state;
    uint64_t uartSilenceMs;
    uint64_t gpuSilenceMs;
    bool safeModeNextBoot;
    std::string statusMessageVi;
    std::string lastUartLine;
};

class VmWatchdog {
public:
    using AbortCallback = std::function<void(WatchdogState, const std::string&)>;
    using ProgressCallback = std::function<bool(std::string& outProgressNote)>;

    VmWatchdog() = default;
    ~VmWatchdog();

    VmWatchdog(const VmWatchdog&) = delete;
    VmWatchdog& operator=(const VmWatchdog&) = delete;

    void start(AbortCallback onAbort,
               uint64_t uartWarnMs = 15000ULL,
               uint64_t uartHangMs = 30000ULL,
               uint64_t gpuHangMs = 20000ULL,
               uint64_t uartProgressHangMs = 0ULL,
               ProgressCallback onCheckProgress = nullptr);
    void stop();

    void onUartLine(const std::string& line);
    void onGpuFramePresented();
    void setSpringBoardPhase(bool active);

    WatchdogSnapshot snapshot() const;

private:
    void monitorLoop();
    static uint64_t nowMs();

    mutable std::mutex mutex_;
    std::mutex joinMutex_;
    std::condition_variable cv_;
    std::thread worker_;
    std::atomic<bool> running_{false};

    AbortCallback abortCallback_;
    ProgressCallback progressCallback_;
    uint64_t uartWarnMs_ = 15000ULL;
    uint64_t uartHangMs_ = 30000ULL;
    uint64_t uartProgressHangMs_ = 0ULL;
    uint64_t gpuHangMs_ = 20000ULL;

    uint64_t bootStartMs_ = 0;
    uint64_t lastUartMs_ = 0;
    uint64_t lastGpuFrameMs_ = 0;
    bool springBoardActive_ = false;
    bool progressExtendedLogged_ = false;
    bool safeModeNextBoot_ = false;
    WatchdogState state_ = WatchdogState::Idle;
    std::string statusMessageVi_ = "Chưa khởi động VM";
    std::string lastUartLine_;
};

} // namespace iosvm
