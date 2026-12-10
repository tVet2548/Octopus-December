#include "watchdog.h"
#include "dual_logger.h"

#include <chrono>

namespace iosvm {

VmWatchdog::~VmWatchdog() {
    stop();
}

uint64_t VmWatchdog::nowMs() {
    using namespace std::chrono;
    return static_cast<uint64_t>(
        duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count());
}

void VmWatchdog::start(AbortCallback onAbort,
                       uint64_t uartWarnMs,
                       uint64_t uartHangMs,
                       uint64_t gpuHangMs) {
    stop();

    {
        std::lock_guard<std::mutex> lock(mutex_);
        abortCallback_ = std::move(onAbort);
        uartWarnMs_ = uartWarnMs;
        uartHangMs_ = uartHangMs;
        gpuHangMs_ = gpuHangMs;

        const uint64_t now = nowMs();
        bootStartMs_ = now;
        lastUartMs_ = now;
        lastGpuFrameMs_ = now;
        springBoardActive_ = false;
        state_ = WatchdogState::BootMonitoring;
        statusMessageVi_ = "Đang giám sát nhịp tim nhân XNU (UART Watchdog)";
        lastUartLine_.clear();
    }

    running_.store(true);
    worker_ = std::thread(&VmWatchdog::monitorLoop, this);
}

void VmWatchdog::stop() {
    running_.store(false);
    cv_.notify_all();
    {
        std::lock_guard<std::mutex> joinLock(joinMutex_);
        if (worker_.joinable()) {
            worker_.join();
        }
    }
    std::lock_guard<std::mutex> lock(mutex_);
    if (state_ == WatchdogState::BootMonitoring ||
        state_ == WatchdogState::UartIoWarning ||
        state_ == WatchdogState::SpringBoardActive) {
        state_ = WatchdogState::Idle;
        statusMessageVi_ = "Đã dừng Watchdog an toàn";
    }
}

void VmWatchdog::onUartLine(const std::string& line) {
    AbortCallback cb;
    bool triggerPanicAbort = false;
    std::string panicMsg;

    {
        std::lock_guard<std::mutex> lock(mutex_);
        lastUartMs_ = nowMs();
        lastUartLine_ = line;

        if (line.find("panic(cpu") != std::string::npos) {
            safeModeNextBoot_ = true;
            state_ = WatchdogState::KernelPanicSafeMode;
            statusMessageVi_ = "Phát hiện Kernel Panic! Tự động bật Safe Mode cho lần chạy kế tiếp.";
            panicMsg = statusMessageVi_ + " Dòng cuối: " + line;
            cb = abortCallback_;
            triggerPanicAbort = true;
        } else if (!springBoardActive_) {
            state_ = WatchdogState::BootMonitoring;
            statusMessageVi_ = "Nhân XNU đang khởi động bình thường";
        }
    }

    if (triggerPanicAbort) {
        DualLogger::instance().log(LogStream::UartKernel, "[WATCHDOG] " + panicMsg);
        DualLogger::instance().flush();
        running_.store(false);
        cv_.notify_all();
        if (cb) {
            cb(WatchdogState::KernelPanicSafeMode, panicMsg);
        }
    }
}

void VmWatchdog::onGpuFramePresented() {
    std::lock_guard<std::mutex> lock(mutex_);
    lastGpuFrameMs_ = nowMs();
    if (springBoardActive_ && state_ != WatchdogState::KernelPanicSafeMode) {
        state_ = WatchdogState::SpringBoardActive;
        statusMessageVi_ = "SpringBoard & Metal2GLES đang xuất khung hình ổn định";
    }
}

void VmWatchdog::setSpringBoardPhase(bool active) {
    std::lock_guard<std::mutex> lock(mutex_);
    springBoardActive_ = active;
    lastGpuFrameMs_ = nowMs();
    if (active) {
        state_ = WatchdogState::SpringBoardActive;
        statusMessageVi_ = "Đã chuyển sang giai đoạn đồ họa SpringBoard";
    }
}

WatchdogSnapshot VmWatchdog::snapshot() const {
    std::lock_guard<std::mutex> lock(mutex_);
    const uint64_t now = nowMs();
    return WatchdogSnapshot{
        state_,
        lastUartMs_ > 0 && now >= lastUartMs_ ? (now - lastUartMs_) : 0,
        lastGpuFrameMs_ > 0 && now >= lastGpuFrameMs_ ? (now - lastGpuFrameMs_) : 0,
        safeModeNextBoot_,
        statusMessageVi_,
        lastUartLine_
    };
}

void VmWatchdog::monitorLoop() {
    std::unique_lock<std::mutex> lock(mutex_);
    while (running_.load()) {
        cv_.wait_for(lock, std::chrono::milliseconds(500), [this] { return !running_.load(); });
        if (!running_.load()) {
            break;
        }

        const uint64_t now = nowMs();
        const uint64_t uartSilence = now - lastUartMs_;
        const uint64_t gpuSilence = now - lastGpuFrameMs_;

        if (!springBoardActive_) {
            if (uartSilence >= uartHangMs_) {
                state_ = WatchdogState::KernelHangDetected;
                statusMessageVi_ = "VM ĐÃ TREO (Kernel Hang) - Đã ngắt an toàn sau 30s im lặng UART";
                const std::string detail = statusMessageVi_ +
                    " | Dòng kẹt cuối: " + (lastUartLine_.empty() ? "<chưa có UART>" : lastUartLine_);
                AbortCallback cb = abortCallback_;
                lock.unlock();
                DualLogger::instance().log(LogStream::UartKernel, "[WATCHDOG] " + detail);
                DualLogger::instance().flush();
                running_.store(false);
                if (cb) {
                    cb(WatchdogState::KernelHangDetected, detail);
                }
                return;
            } else if (uartSilence >= uartWarnMs_) {
                if (state_ != WatchdogState::UartIoWarning) {
                    state_ = WatchdogState::UartIoWarning;
                    statusMessageVi_ = "Nhân XNU đang xử lý nặng hoặc nghẽn I/O (>15s chưa có UART mới)";
                    DualLogger::instance().log(LogStream::UartKernel, "[WATCHDOG_WARN] " + statusMessageVi_);
                }
            }
        } else {
            if (gpuSilence >= gpuHangMs_) {
                state_ = WatchdogState::GpuStallDetected;
                statusMessageVi_ = "Treo luồng đồ họa GPU (>20s không có khung hình Metal2GLES). Gợi ý bật giảm tải shader.";
                const std::string detail = statusMessageVi_;
                AbortCallback cb = abortCallback_;
                lock.unlock();
                DualLogger::instance().log(LogStream::Metal2Gles, "[WATCHDOG_GPU] " + detail);
                DualLogger::instance().flush();
                running_.store(false);
                if (cb) {
                    cb(WatchdogState::GpuStallDetected, detail);
                }
                return;
            }
        }
    }
}

} // namespace iosvm
