#include "d10ap_machine.h"
#include "dual_logger.h"
#include "gpu_self_test.h"
#include "metal2gles.h"
#include "sandbox_ffi.h"
#include "touch_mapper.h"
#include "vm_config.h"
#include "watchdog.h"
#include "xnu_loader.h"

#include <android/native_window_jni.h>
#include <jni.h>

#include <algorithm>
#include <cstdio>
#include <mutex>
#include <sstream>
#include <string>
#include <vector>

namespace iosvm {
struct HardwareSelfTestReport {
    bool ramBudgetOk = false;
    uint64_t hostMemAvailableMiB = 0;
    uint64_t testedGuestMmapMiB = 0;
    bool gpuOk = false;
    GpuSelfTestResult gpu;
    bool slirpSocketOk = false;
    std::string slirpDetail;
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

std::mutex gVmMutex;
iosvm::D10ApMachine gD10ApVm;

std::mutex gPresenterMutex;
iosvm::Metal2GlesPresenter gPresenter;
std::vector<uint8_t> gStagingFbRgba;

std::string jstringToStd(JNIEnv* env, jstring jstr) {
    if (!jstr) return "";
    const char* chars = env->GetStringUTFChars(jstr, nullptr);
    if (!chars) return "";
    std::string out(chars);
    env->ReleaseStringUTFChars(jstr, chars);
    return out;
}

std::string jsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (char c : s) {
        if (c == '"') out += "\\\"";
        else if (c == '\\') out += "\\\\";
        else if (c == '\n') out += "\\n";
        else if (c == '\r') continue;
        else out += c;
    }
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
Java_com_iosvm_u11plus_NativeVmBridge_nativeInspectIosSandbox(
        JNIEnv* env, jobject /*thiz*/, jstring sandboxRoot) {
    const std::string root = jstringToStd(env, sandboxRoot);
    const auto info = iosvm::inspectIosSandboxArtifacts(root);
    return env->NewStringUTF(info.toJson().c_str());
}

JNIEXPORT jstring JNICALL
Java_com_iosvm_u11plus_NativeVmBridge_nativeProcessIosSandbox(
        JNIEnv* env, jobject /*thiz*/, jstring sandboxRoot) {
    const std::string root = jstringToStd(env, sandboxRoot);
    const auto info = iosvm::processIosSandboxArtifacts(root);
    return env->NewStringUTF(info.toJson().c_str());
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
    const auto vmSt = gD10ApVm.status();
    const auto snap = vmSt.running ? vmSt.watchdog : gWatchdog.snapshot();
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

JNIEXPORT jboolean JNICALL
Java_com_iosvm_u11plus_NativeVmBridge_nativeStartD10ApVm(
        JNIEnv* env, jobject /*thiz*/,
        jstring sandboxRoot, jstring rootfsPath, jboolean verboseBoot, jboolean hostWifiSlirp,
        jboolean dummyStubs, jboolean watchdog30s, jboolean safeMode,
        jboolean reduceShaderLoad) {
    std::lock_guard<std::mutex> lock(gVmMutex);
    iosvm::VmBootConfig cfg{};
    cfg.sandboxRoot = jstringToStd(env, sandboxRoot);
    cfg.rootfsPath = jstringToStd(env, rootfsPath);
    cfg.verboseBoot = (verboseBoot == JNI_TRUE);
    cfg.hostWifiSlirp = (hostWifiSlirp == JNI_TRUE);
    cfg.dummyStubsEnabled = (dummyStubs == JNI_TRUE);
    cfg.watchdogAutoAbort30s = (watchdog30s == JNI_TRUE);
    cfg.safeMode = (safeMode == JNI_TRUE);
    cfg.reduceShaderLoad = (reduceShaderLoad == JNI_TRUE);
    cfg.vcpuCount = 2;
    return gD10ApVm.start(cfg) ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT void JNICALL
Java_com_iosvm_u11plus_NativeVmBridge_nativeStopD10ApVm(
        JNIEnv* /*env*/, jobject /*thiz*/) {
    std::lock_guard<std::mutex> lock(gVmMutex);
    gD10ApVm.stop();
}

JNIEXPORT jstring JNICALL
Java_com_iosvm_u11plus_NativeVmBridge_nativeGetD10ApStatusJson(
        JNIEnv* env, jobject /*thiz*/) {
    const auto st = gD10ApVm.status();
    char pcBuf[32], opcPcBuf[32], opcBuf[16];
    std::snprintf(pcBuf, sizeof(pcBuf), "0x%llx", static_cast<unsigned long long>(st.guestPc));
    std::snprintf(opcPcBuf, sizeof(opcPcBuf), "0x%llx", static_cast<unsigned long long>(st.unhandledOpcodePc));
    std::snprintf(opcBuf, sizeof(opcBuf), "0x%08x", st.unhandledOpcode);

    std::ostringstream js;
    js << "{"
       << "\"running\":" << (st.running ? "true" : "false") << ","
       << "\"sourceFormat\":\"" << jsonEscape(st.sourceFormat) << "\","
       << "\"instructionsExecuted\":" << st.instructionsExecuted << ","
       << "\"uptimeMs\":" << st.uptimeMs << ","
       << "\"uartLinesEmitted\":" << st.uartLinesEmitted << ","
       << "\"gpuFramesPresented\":" << st.gpuFramesPresented << ","
       << "\"guestFbWrites\":" << st.guestFbWrites << ","
       << "\"guestPc\":\"" << pcBuf << "\","
       << "\"mmuEnabled\":" << (st.mmuEnabled ? "true" : "false") << ","
       << "\"unhandledOpcode\":\"" << (st.unhandledOpcode != 0 ? opcBuf : "") << "\","
       << "\"unhandledOpcodePc\":\"" << (st.unhandledOpcodePc != 0 ? opcPcBuf : "") << "\","
       << "\"vcpuThreads\":" << st.vcpuThreads << ","
       << "\"springBoardReady\":" << (st.springBoardReady ? "true" : "false") << ","
       << "\"guestOwnsFramebuffer\":" << (st.guestOwnsFramebuffer ? "true" : "false") << ","
       << "\"displayAsleep\":" << (st.displayAsleep ? "true" : "false") << ","
       << "\"guestVolumePercent\":" << st.guestVolumePercent << ","
       << "\"blurStubbedActive\":" << (st.blurStubbedActive ? "true" : "false") << ","
       << "\"stubbedServicesCount\":" << st.paravirtStubs.stubbedServiceCount << ","
       << "\"telemetryStubCount\":" << st.paravirtStubs.telemetryStubCount << ","
       << "\"estimatedRamSavedMiB\":" << st.paravirtStubs.estimatedRamSavedMiB << ","
       << "\"slirpEnabled\":" << (st.slirp.enabled ? "true" : "false") << ","
       << "\"slirpGuestIp\":\"" << jsonEscape(st.slirp.assignedGuestIp) << "\","
       << "\"slirpTxFrames\":" << st.slirp.txFrames << ","
       << "\"slirpRxFrames\":" << st.slirp.rxFrames << ","
       << "\"watchdogState\":" << static_cast<int32_t>(st.watchdog.state) << ","
       << "\"watchdogMsg\":\"" << jsonEscape(st.watchdog.statusMessageVi) << "\","
       << "\"safeModeNextBoot\":" << (st.watchdog.safeModeNextBoot ? "true" : "false") << ","
       << "\"haltReason\":\"" << jsonEscape(st.haltReason) << "\","
       << "\"lastError\":\"" << jsonEscape(st.lastError) << "\""
       << "}";
    return env->NewStringUTF(js.str().c_str());
}

JNIEXPORT jstring JNICALL
Java_com_iosvm_u11plus_NativeVmBridge_nativeTestSlirpNat(
        JNIEnv* env, jobject /*thiz*/) {
    std::lock_guard<std::mutex> lock(gVmMutex);
    std::string summary;
    const bool ok = gD10ApVm.runSlirpProbe(summary);
    return env->NewStringUTF((std::string(ok ? "PASS|" : "FAIL|") + summary).c_str());
}

JNIEXPORT void JNICALL
Java_com_iosvm_u11plus_NativeVmBridge_nativeSendVirtualKey(
        JNIEnv* env, jobject /*thiz*/, jstring keyName) {
    gD10ApVm.sendVirtualKey(jstringToStd(env, keyName));
}

JNIEXPORT jboolean JNICALL
Java_com_iosvm_u11plus_NativeVmBridge_nativeInitDisplaySurface(
        JNIEnv* env, jobject /*thiz*/,
        jobject surface, jstring sandboxRoot,
        jboolean vsyncEnabled, jboolean reduceShaderLoad) {
    if (!surface) return JNI_FALSE;
    ANativeWindow* win = ANativeWindow_fromSurface(env, surface);
    if (!win) return JNI_FALSE;

    const std::string root = jstringToStd(env, sandboxRoot);
    std::lock_guard<std::mutex> lock(gPresenterMutex);
    const bool ok = gPresenter.initialize(
        win, root, vsyncEnabled == JNI_TRUE, reduceShaderLoad == JNI_TRUE);
    ANativeWindow_release(win);
    return ok ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT void JNICALL
Java_com_iosvm_u11plus_NativeVmBridge_nativeReleaseDisplaySurface(
        JNIEnv* /*env*/, jobject /*thiz*/) {
    std::lock_guard<std::mutex> lock(gPresenterMutex);
    gPresenter.shutdown();
}

JNIEXPORT void JNICALL
Java_com_iosvm_u11plus_NativeVmBridge_nativeSetVsyncEnabled(
        JNIEnv* /*env*/, jobject /*thiz*/, jboolean enabled) {
    std::lock_guard<std::mutex> lock(gPresenterMutex);
    gPresenter.setVsyncEnabled(enabled == JNI_TRUE);
}

JNIEXPORT void JNICALL
Java_com_iosvm_u11plus_NativeVmBridge_nativeSetReduceShaderLoad(
        JNIEnv* /*env*/, jobject /*thiz*/, jboolean reduce) {
    const bool r = (reduce == JNI_TRUE);
    {
        std::lock_guard<std::mutex> lock(gPresenterMutex);
        gPresenter.setReduceShaderLoad(r);
    }
    gD10ApVm.setReduceShaderLoad(r);
}

JNIEXPORT jboolean JNICALL
Java_com_iosvm_u11plus_NativeVmBridge_nativePresentVmFrame(
        JNIEnv* /*env*/, jobject /*thiz*/,
        jint surfaceWidth, jint surfaceHeight, jint bottomReservedPx) {
    std::lock_guard<std::mutex> lock(gPresenterMutex);
    if (!gD10ApVm.copyGuestFramebuffer(gStagingFbRgba) || gStagingFbRgba.empty()) {
        return JNI_FALSE;
    }
    const bool ok = gPresenter.presentLinearFramebuffer(
        gStagingFbRgba.data(),
        surfaceWidth,
        surfaceHeight,
        bottomReservedPx,
        []() { gD10ApVm.notifyGpuFramePresented(); });
    return ok ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT void JNICALL
Java_com_iosvm_u11plus_NativeVmBridge_nativeDispatchGuestTouches(
        JNIEnv* env, jobject /*thiz*/,
        jfloatArray touchFlatArray, jint pointerCount) {
    if (!touchFlatArray || pointerCount <= 0) return;
    const jint clamped = std::min<jint>(pointerCount, static_cast<jint>(iosvm::kMaxTouchPointers));
    const jsize arrayLen = env->GetArrayLength(touchFlatArray);
    if (arrayLen < clamped * 6) return;

    jfloat buf[iosvm::kMaxTouchPointers * 6]{};
    env->GetFloatArrayRegion(touchFlatArray, 0, clamped * 6, buf);

    std::vector<iosvm::MappedTouchPoint> pts;
    pts.reserve(static_cast<size_t>(clamped));
    for (jint i = 0; i < clamped; ++i) {
        iosvm::MappedTouchPoint pt{};
        pt.pointerId = static_cast<int32_t>(buf[i * 6 + 0]);
        pt.guestX = buf[i * 6 + 1];
        pt.guestY = buf[i * 6 + 2];
        pt.forceNormalized = buf[i * 6 + 3];
        pt.insideActiveViewport = (buf[i * 6 + 4] > 0.5f);
        pt.threeDTouchTriggered = (buf[i * 6 + 5] > 0.5f);
        pts.push_back(pt);
    }
    gD10ApVm.dispatchGuestTouches(pts);
}

JNIEXPORT jstring JNICALL
Java_com_iosvm_u11plus_NativeVmBridge_nativeGetMetal2GlesStats(
        JNIEnv* env, jobject /*thiz*/) {
    std::lock_guard<std::mutex> lock(gPresenterMutex);
    std::ostringstream js;
    js << "{"
       << "\"vsync\":" << (gPresenter.isVsyncEnabled() ? "true" : "false") << ","
       << "\"cacheHit\":" << (gPresenter.lastFrameUsedCache() ? "true" : "false") << ","
       << "\"cacheEntries\":" << gPresenter.shaderCacheEntries() << ","
       << "\"renderer\":\"" << jsonEscape(gPresenter.rendererSummary()) << "\""
       << "}";
    return env->NewStringUTF(js.str().c_str());
}

JNIEXPORT jstring JNICALL
Java_com_iosvm_u11plus_NativeVmBridge_nativeSaveSnapshot(
        JNIEnv* env, jobject /*thiz*/, jstring snapshotPath) {
    const std::string path = jstringToStd(env, snapshotPath);
    std::lock_guard<std::mutex> lock(gVmMutex);
    const auto r = gD10ApVm.saveSnapshot(path);
    std::string out = std::string(r.ok ? "PASS|" : "FAIL|") +
                      std::to_string(r.fileBytes) + "|" +
                      std::to_string(r.dirtyBlocks) + "|" +
                      std::to_string(r.elapsedMs) + "|" +
                      r.messageVi;
    return env->NewStringUTF(out.c_str());
}

JNIEXPORT jstring JNICALL
Java_com_iosvm_u11plus_NativeVmBridge_nativeLoadSnapshot(
        JNIEnv* env, jobject /*thiz*/,
        jstring snapshotPath, jstring sandboxRoot, jstring rootfsPath,
        jboolean verboseBoot, jboolean hostWifiSlirp,
        jboolean dummyStubs, jboolean watchdog30s,
        jboolean reduceShaderLoad) {
    const std::string path = jstringToStd(env, snapshotPath);
    iosvm::VmBootConfig cfg{};
    cfg.sandboxRoot = jstringToStd(env, sandboxRoot);
    cfg.rootfsPath = jstringToStd(env, rootfsPath);
    cfg.verboseBoot = (verboseBoot == JNI_TRUE);
    cfg.hostWifiSlirp = (hostWifiSlirp == JNI_TRUE);
    cfg.dummyStubsEnabled = (dummyStubs == JNI_TRUE);
    cfg.watchdogAutoAbort30s = (watchdog30s == JNI_TRUE);
    cfg.safeMode = false;
    cfg.reduceShaderLoad = (reduceShaderLoad == JNI_TRUE);
    cfg.vcpuCount = 2;

    std::lock_guard<std::mutex> lock(gVmMutex);
    const auto r = gD10ApVm.loadSnapshot(path, cfg);
    std::string out = std::string(r.ok ? "PASS|" : "FAIL|") +
                      std::to_string(r.fileBytes) + "|" +
                      std::to_string(r.dirtyBlocks) + "|" +
                      std::to_string(r.elapsedMs) + "|" +
                      r.messageVi;
    return env->NewStringUTF(out.c_str());
}

JNIEXPORT void JNICALL
Java_com_iosvm_u11plus_NativeVmBridge_nativeSendTextInput(
        JNIEnv* env, jobject /*thiz*/, jstring utf8Text) {
    gD10ApVm.sendTextInput(jstringToStd(env, utf8Text));
}

JNIEXPORT jboolean JNICALL
Java_com_iosvm_u11plus_NativeVmBridge_nativeSyncClipboardToGuest(
        JNIEnv* env, jobject /*thiz*/, jstring utf8Text) {
    const bool ok = gD10ApVm.syncClipboardFromAndroid(jstringToStd(env, utf8Text));
    return ok ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jstring JNICALL
Java_com_iosvm_u11plus_NativeVmBridge_nativeReadClipboardFromGuest(
        JNIEnv* env, jobject /*thiz*/) {
    const std::string txt = gD10ApVm.readGuestClipboard();
    return env->NewStringUTF(txt.c_str());
}

JNIEXPORT jbyteArray JNICALL
Java_com_iosvm_u11plus_NativeVmBridge_nativeCopyGuestFramebufferRgba(
        JNIEnv* env, jobject /*thiz*/) {
    std::vector<uint8_t> rgba;
    if (!gD10ApVm.copyGuestFramebuffer(rgba) || rgba.empty()) {
        return nullptr;
    }
    jbyteArray out = env->NewByteArray(static_cast<jsize>(rgba.size()));
    if (!out) return nullptr;
    env->SetByteArrayRegion(
        out, 0, static_cast<jsize>(rgba.size()),
        reinterpret_cast<const jbyte*>(rgba.data()));
    return out;
}

} // extern "C"
