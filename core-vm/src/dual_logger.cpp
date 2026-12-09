#include "dual_logger.h"

#include <android/log.h>
#include <chrono>
#include <cstdio>
#include <filesystem>

namespace fs = std::filesystem;

namespace iosvm {

namespace {
constexpr const char* kLogTag = "iOS11VM_DualLogger";

std::string formatTimestampPrefix() {
    using namespace std::chrono;
    const auto now = system_clock::now();
    const auto ms = duration_cast<milliseconds>(now.time_since_epoch()) % 1000;
    const std::time_t tt = system_clock::to_time_t(now);
    std::tm tmVal{};
    localtime_r(&tt, &tmVal);
    char buf[40];
    std::snprintf(buf, sizeof(buf), "[%02d:%02d:%02d.%03lld] ",
                  tmVal.tm_hour, tmVal.tm_min, tmVal.tm_sec,
                  static_cast<long long>(ms.count()));
    return std::string(buf);
}
} // namespace

DualLogger& DualLogger::instance() {
    static DualLogger singleton;
    return singleton;
}

DualLogger::~DualLogger() {
    flush();
}

bool DualLogger::initialize(const std::string& logsDir) {
    std::lock_guard<std::mutex> lock(mutex_);
    std::error_code ec;
    fs::create_directories(logsDir, ec);
    if (ec) {
        __android_log_print(ANDROID_LOG_ERROR, kLogTag,
                            "Failed to create logsDir %s: %s",
                            logsDir.c_str(), ec.message().c_str());
        return false;
    }

    if (uartFile_.is_open()) uartFile_.close();
    if (gpuFile_.is_open()) gpuFile_.close();

    logsDir_ = logsDir;
    const std::string uartPath = logsDir + "/uart_kernel.log";
    const std::string gpuPath = logsDir + "/metal2gles.log";

    uartFile_.open(uartPath, std::ios::out | std::ios::app);
    gpuFile_.open(gpuPath, std::ios::out | std::ios::app);
    initialized_ = uartFile_.is_open() && gpuFile_.is_open();
    return initialized_;
}

void DualLogger::log(LogStream stream, const std::string& line) {
    const std::string stamped = formatTimestampPrefix() + line;

    std::lock_guard<std::mutex> lock(mutex_);
    auto& ring = (stream == LogStream::UartKernel) ? uartRing_ : gpuRing_;
    if (ring.size() >= kRingCapacity) {
        ring.erase(ring.begin());
    }
    ring.push_back(stamped);

    if (initialized_) {
        std::ofstream& out = (stream == LogStream::UartKernel) ? uartFile_ : gpuFile_;
        if (out.is_open()) {
            out << stamped << '\n';
        }
    }

    __android_log_print(
        ANDROID_LOG_INFO,
        stream == LogStream::UartKernel ? "iOS11VM_UART" : "iOS11VM_Metal2GLES",
        "%s",
        stamped.c_str());
}

std::vector<std::string> DualLogger::recentLines(LogStream stream, size_t maxCount) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto& ring = (stream == LogStream::UartKernel) ? uartRing_ : gpuRing_;
    if (ring.size() <= maxCount) {
        return ring;
    }
    return std::vector<std::string>(ring.end() - static_cast<std::ptrdiff_t>(maxCount), ring.end());
}

void DualLogger::flush() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (uartFile_.is_open()) uartFile_.flush();
    if (gpuFile_.is_open()) gpuFile_.flush();
}

} // namespace iosvm
