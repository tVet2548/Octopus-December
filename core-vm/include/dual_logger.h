#pragma once

#include <cstddef>
#include <fstream>
#include <mutex>
#include <string>
#include <vector>

namespace iosvm {

enum class LogStream {
    UartKernel,
    Metal2Gles
};

class DualLogger {
public:
    static DualLogger& instance();

    bool initialize(const std::string& logsDir);
    void log(LogStream stream, const std::string& line);
    std::vector<std::string> recentLines(LogStream stream, size_t maxCount = 64) const;
    void flush();

private:
    DualLogger() = default;
    ~DualLogger();
    DualLogger(const DualLogger&) = delete;
    DualLogger& operator=(const DualLogger&) = delete;

    static constexpr size_t kRingCapacity = 256;

    mutable std::mutex mutex_;
    bool initialized_ = false;
    std::string logsDir_;
    std::ofstream uartFile_;
    std::ofstream gpuFile_;
    std::vector<std::string> uartRing_;
    std::vector<std::string> gpuRing_;
};

} // namespace iosvm
