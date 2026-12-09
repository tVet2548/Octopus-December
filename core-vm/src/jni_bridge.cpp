#include "dual_logger.h"
#include "gpu_self_test.h"
#include "sandbox_ffi.h"
#include "touch_mapper.h"
#include "vm_config.h"
#include "watchdog.h"

#include <android/native_window_jni.h>
#include <jni.h>

#include <mutex>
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
HardwareSelfTestReport executePhase1HardwareSelfTest(const std::string& sandboxRoot);
} // namespace iosvm

namespace {
std::mutex gWatchdogMutex;
iosvm::VmWatchdog gWatchdog;
std::string gLastWatchdogAlert;

std::string jstringToStd(JNIEnv* env, jstring jstr) {
    if (!jstr) return "";
    const char* chars = env->GetStringUTFChars(jstr, nullptr);
    if (!chars) return "";
    std::string out(chars);
    env->ReleaseStringUTFChars(jstr, chars);
    return out;
}
} // namespace

extern "C" {

JNIEXPORT jint JNICALL
Java_com_iosvm_u11plus_NativeVmBridge_nativeInitSandbox(
        JNIEnv* env, jobject /*thiz*/, jstring sandboxRoot) {
    const std::string root = jstringToStd(env, sandboxRoot);
    if (root.empty()) return -1;
    iosvm::DualLogger::instance().initialize(root + "/logs");
    return sandbox_init(root.c_str());
}

JNIEXPORT jstring JNICALL
Java_com_iosvm_u11plus_NativeVmBridge_nativeRunHardwareSelfTest(
        JNIEnv* env, jobject /*thiz*/, jstring sandboxRoot) {
    const std::string root = jstringToStd(env, sandboxRoot);
    const auto report = iosvm::executePhase1HardwareSelfTest(root);
    return env->NewStringUTF(report.summaryJson.c_str());
}

JNIEXPORT jboolean JNICALL
Java_com_iosvm_u11plus_NativeVmBridge_nativeRenderCalibrationSurface(
        JNIEnv* env, jobject /*thiz*/, jobject surface,
        jint surfaceWidth, jint surfaceHeight, jint bottomReservedPx) {
    if (!surface) return JNI_FALSE;
    ANativeWindow* win = ANativeWindow_fromSurface(env, surface);
    if (!win) return JNI_FALSE;
    const bool ok = iosvm::renderCalibrationFrameToWindow(
        win, surfaceWidth, surfaceHeight, bottomReservedPx);
    ANativeWindow_release(win);
    return ok ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jfloatArray JNICALL
Java_com_iosvm_u11plus_NativeVmBridge_nativeMapTouchToGuest(
        JNIEnv* env, jobject /*thiz*/,
        jint pointerId, jfloat rawX, jfloat rawY,
        jfloat touchSize, jlong holdDurationMs,
        jint surfaceWidth, jint surfaceHeight, jint bottomReservedPx) {
    const auto vp = iosvm::computeCenteredGuestViewport(
        surfaceWidth, surfaceHeight, bottomReservedPx);
    const auto mapped = iosvm::mapTouchToGuest(
        pointerId, rawX, rawY, touchSize,
        holdDurationMs > 0 ? static_cast<uint64_t>(holdDurationMs) : 0ULL,
        vp);

    jfloatArray out = env->NewFloatArray(5);
    if (!out) return nullptr;
    const jfloat vals[5] = {
        mapped.guestX,
        mapped.guestY,
        mapped.forceNormalized,
        mapped.insideActiveViewport ? 1.0f : 0.0f,
        mapped.threeDTouchTriggered ? 1.0f : 0.0f
    };
    env->SetFloatArrayRegion(out, 0, 5, vals);
    return out;
}

JNIEXPORT void JNICALL
Java_com_iosvm_u11plus_NativeVmBridge_nativeStartWatchdog(
        JNIEnv* /*env*/, jobject /*thiz*/,
        jlong uartWarnMs, jlong uartHangMs, jlong gpuHangMs) {
    std::lock_guard<std::mutex> lock(gWatchdogMutex);
    gLastWatchdogAlert.clear();
    gWatchdog.start(
        [](iosvm::WatchdogState /*state*/, const std::string& reason) {
            gLastWatchdogAlert = reason;
        },
        static_cast<uint64_t>(uartWarnMs > 0 ? uartWarnMs : iosvm::kWatchdogUartWarnMs),
        static_cast<uint64_t>(uartHangMs > 0 ? uartHangMs : iosvm::kWatchdogUartHangMs),
        static_cast<uint64_t>(gpuHangMs > 0 ? gpuHangMs : iosvm::kWatchdogGpuHangMs));
}

JNIEXPORT void JNICALL
Java_com_iosvm_u11plus_NativeVmBridge_nativeStopWatchdog(
        JNIEnv* /*env*/, jobject /*thiz*/) {
    std::lock_guard<std::mutex> lock(gWatchdogMutex);
    gWatchdog.stop();
}

JNIEXPORT void JNICALL
Java_com_iosvm_u11plus_NativeVmBridge_nativeFeedUartLine(
        JNIEnv* env, jobject /*thiz*/, jstring line) {
    const std::string s = jstringToStd(env, line);
    iosvm::DualLogger::instance().log(iosvm::LogStream::UartKernel, s);
    gWatchdog.onUartLine(s);
}

JNIEXPORT jstring JNICALL
Java_com_iosvm_u11plus_NativeVmBridge_nativeGetWatchdogStatus(
        JNIEnv* env, jobject /*thiz*/) {
    const auto snap = gWatchdog.snapshot();
    std::string payload = std::to_string(static_cast<int32_t>(snap.state)) + "|" +
                          std::to_string(snap.uartSilenceMs) + "|" +
                          std::to_string(snap.gpuSilenceMs) + "|" +
                          (snap.safeModeNextBoot ? "1" : "0") + "|" +
                          snap.statusMessageVi;
    return env->NewStringUTF(payload.c_str());
}

JNIEXPORT jstring JNICALL
Java_com_iosvm_u11plus_NativeVmBridge_nativeGetRecentLogs(
        JNIEnv* env, jobject /*thiz*/, jint streamId, jint maxLines) {
    const auto stream = (streamId == 1)
        ? iosvm::LogStream::Metal2Gles
        : iosvm::LogStream::UartKernel;
    const auto lines = iosvm::DualLogger::instance().recentLines(
        stream, static_cast<size_t>(maxLines > 0 ? maxLines : 32));
    std::string joined;
    for (const auto& l : lines) {
        joined += l;
        joined += '\n';
    }
    return env->NewStringUTF(joined.c_str());
}

} // extern "C"
