#include "dual_logger.h"
#include "gpu_self_test.h"
#include "sandbox_ffi.h"
#include "touch_mapper.h"
#include "vm_config.h"
#include "watchdog.h"

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>

namespace iosvm {

struct HardwareSelfTestReport {
    bool ramBudgetOk = false;
    uint64_t hostMemAvailableMiB = 0;
    uint64_t testedGuestMmapMiB = 0;

    bool gpuOk = false;
    GpuSelfTestResult gpu;

    bool slirpSocketOk = false;
    bool rustSandboxOk = false;
    bool watchdogOk = false;
    bool touchMapperOk = false;
    std::string summaryJson;
};

namespace {

uint64_t readMemAvailableMiB() {
    std::ifstream meminfo("/proc/meminfo");
    std::string key;
    uint64_t valueKb = 0;
    std::string unit;
    while (meminfo >> key >> valueKb >> unit) {
        if (key == "MemAvailable:") {
            return valueKb / 1024ULL;
        }
    }
    return 0;
}

bool testGuestRamMmapCap(uint64_t& outTestedMiB) {
    // Reserve exact 1.5 GiB virtual guest address space cleanly (lazy anonymous mapping)
    // and touch 4 MiB sample stride pages to verify non-root userspace mmap capacity,
    // then immediately munmap without leaking host RAM.
    const size_t capBytes = static_cast<size_t>(kVmMaxGuestRamBytes);
    void* region = mmap(nullptr, capBytes, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (region == MAP_FAILED) {
        outTestedMiB = 0;
        return false;
    }

    auto* bytePtr = static_cast<volatile uint8_t*>(region);
    const size_t stride = 64ULL * 1024ULL * 1024ULL; // Touch 1 page every 64 MiB
    for (size_t off = 0; off < capBytes; off += stride) {
        bytePtr[off] = 0xA1;
    }
    const bool verified = (bytePtr[0] == 0xA1);
    munmap(region, capBytes);
    outTestedMiB = verified ? kVmMaxGuestRamMiB : 0;
    return verified;
}

bool testUserspaceSlirpSockets() {
    int udpSock = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    if (udpSock < 0) return false;
    close(udpSock);

    int pair[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, pair) != 0) {
        return false;
    }
    const char ping = 'S';
    const ssize_t wrote = write(pair[0], &ping, 1);
    char pong = 0;
    const ssize_t got = read(pair[1], &pong, 1);
    close(pair[0]);
    close(pair[1]);
    return (wrote == 1 && got == 1 && pong == 'S');
}

bool testWatchdogStateMachine() {
    VmWatchdog wd;
    bool aborted = false;
    wd.start([&](WatchdogState, const std::string&) { aborted = true; }, 100, 300, 200);
    wd.onUartLine("iBoot-4076.60.16 D10AP userspace boot probe");
    const auto snap = wd.snapshot();
    wd.stop();
    return !aborted && snap.lastUartLine.find("D10AP") != std::string::npos;
}

bool testTouchMapperCalibration() {
    // HTC U11+ 1440x2880 (18:9), reserve 140px bottom bezel toolbar
    const ViewportRect vp = computeCenteredGuestViewport(1440, 2880, 140);
    const MappedTouchPoint center = mapTouchToGuest(
        0, vp.x + vp.width * 0.5f, vp.y + vp.height * 0.5f, 0.30f, 380ULL, vp);
    const MappedTouchPoint bezel = mapTouchToGuest(
        1, 720.0f, 2850.0f, 0.12f, 50ULL, vp);
    return center.insideActiveViewport &&
           center.threeDTouchTriggered &&
           center.guestX > 370.0f && center.guestX < 380.0f &&
           !bezel.insideActiveViewport;
}

std::string jsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (char c : s) {
        if (c == '"') out += "\\\"";
        else if (c == '\\') out += "\\\\";
        else if (c == '\n') out += "\\n";
        else out += c;
    }
    return out;
}

} // namespace

HardwareSelfTestReport executePhase1HardwareSelfTest(const std::string& sandboxRoot) {
    HardwareSelfTestReport report;

    DualLogger::instance().initialize(sandboxRoot + "/logs");
    DualLogger::instance().log(LogStream::UartKernel,
        "=== Phase 1 Hardware Self-Test Started (Target: HTC U11+ API 28 / Guest: D10AP iOS 11.4.1) ===");

    report.hostMemAvailableMiB = readMemAvailableMiB();
    report.ramBudgetOk = testGuestRamMmapCap(report.testedGuestMmapMiB);
    DualLogger::instance().log(LogStream::UartKernel,
        "RAM Probe: HostAvailable=" + std::to_string(report.hostMemAvailableMiB) +
        " MiB | ReservedCap=" + std::to_string(report.testedGuestMmapMiB) + " MiB");

    report.gpu = runAdrenoGpuSelfTest(sandboxRoot);
    report.gpuOk = report.gpu.hardwareBufferOk && report.gpu.eglImageZeroCopyOk && report.gpu.gles31Ok;

    report.slirpSocketOk = testUserspaceSlirpSockets();
    DualLogger::instance().log(LogStream::UartKernel,
        std::string("Userspace libslirp socket probe: ") + (report.slirpSocketOk ? "PASS" : "FAIL"));

    report.rustSandboxOk = (sandbox_self_test(sandboxRoot.c_str()) == 0);
    DualLogger::instance().log(LogStream::UartKernel,
        std::string("Rust core-sandbox VFS & Mach-O probe: ") + (report.rustSandboxOk ? "PASS" : "FAIL"));

    report.watchdogOk = testWatchdogStateMachine();
    report.touchMapperOk = testTouchMapperCalibration();
    DualLogger::instance().flush();

    std::ostringstream js;
    js << "{"
       << "\"ramBudgetOk\":" << (report.ramBudgetOk ? "true" : "false") << ","
       << "\"hostMemAvailableMiB\":" << report.hostMemAvailableMiB << ","
       << "\"testedGuestMmapMiB\":" << report.testedGuestMmapMiB << ","
       << "\"gpuHardwareBufferOk\":" << (report.gpu.hardwareBufferOk ? "true" : "false") << ","
       << "\"gpuEglZeroCopyOk\":" << (report.gpu.eglImageZeroCopyOk ? "true" : "false") << ","
       << "\"gpuGles31Ok\":" << (report.gpu.gles31Ok ? "true" : "false") << ","
       << "\"gpuShaderCacheOk\":" << (report.gpu.shaderCacheOk ? "true" : "false") << ","
       << "\"glRenderer\":\"" << jsonEscape(report.gpu.glRenderer) << "\","
       << "\"glVersion\":\"" << jsonEscape(report.gpu.glVersion) << "\","
       << "\"slirpSocketOk\":" << (report.slirpSocketOk ? "true" : "false") << ","
       << "\"rustSandboxOk\":" << (report.rustSandboxOk ? "true" : "false") << ","
       << "\"watchdogOk\":" << (report.watchdogOk ? "true" : "false") << ","
       << "\"touchMapperOk\":" << (report.touchMapperOk ? "true" : "false")
       << "}";
    report.summaryJson = js.str();
    return report;
}

} // namespace iosvm
