package com.iosvm.u11plus

import android.view.Surface

object NativeVmBridge {
    @Volatile
    var isNativeLoaded: Boolean = false
        private set

    @Volatile
    var nativeLoadError: String? = null
        private set

    init {
        try {
            System.loadLibrary("c++_shared")
            System.loadLibrary("core_sandbox")
            System.loadLibrary("core_vm")
            isNativeLoaded = true
        } catch (t: Throwable) {
            isNativeLoaded = false
            nativeLoadError = "${t.javaClass.simpleName}: ${t.message}"
        }
    }

    external fun nativeInitSandbox(sandboxRoot: String): Int
    external fun nativeInspectIosSandbox(sandboxRoot: String): String
    external fun nativeProcessIosSandbox(sandboxRoot: String): String
    external fun nativeRunHardwareSelfTest(sandboxRoot: String): String
    external fun nativeRenderCalibrationSurface(
        surface: Surface,
        surfaceWidth: Int,
        surfaceHeight: Int,
        bottomReservedPx: Int
    ): Boolean

    external fun nativeMapTouchToGuest(
        pointerId: Int,
        rawX: Float,
        rawY: Float,
        touchSize: Float,
        holdDurationMs: Long,
        surfaceWidth: Int,
        surfaceHeight: Int,
        bottomReservedPx: Int
    ): FloatArray

    external fun nativeStartWatchdog(
        uartWarnMs: Long,
        uartHangMs: Long,
        gpuHangMs: Long
    )

    external fun nativeStopWatchdog()
    external fun nativeFeedUartLine(line: String)
    external fun nativeGetWatchdogStatus(): String
    external fun nativeGetRecentLogs(streamId: Int, maxLines: Int): String

    // Phase 2 + 3: D10AP QEMU-iOS MTTCG + XNU Loader + libslirp + Metal2GLES
    external fun nativeStartD10ApVm(
        sandboxRoot: String,
        rootfsPath: String,
        verboseBoot: Boolean,
        hostWifiSlirp: Boolean,
        dummyStubs: Boolean,
        watchdog30s: Boolean,
        safeMode: Boolean,
        reduceShaderLoad: Boolean
    ): Boolean

    external fun nativeStopD10ApVm()
    external fun nativeGetD10ApStatusJson(): String
    external fun nativeTestSlirpNat(): String
    external fun nativeSendVirtualKey(keyName: String)

    // Phase 3: Early Boot Apple Logo Linear FB + AHardwareBuffer + SPIRV-Cross Metal2GLES
    external fun nativeInitDisplaySurface(
        surface: Surface,
        sandboxRoot: String,
        vsyncEnabled: Boolean,
        reduceShaderLoad: Boolean
    ): Boolean

    external fun nativeReleaseDisplaySurface()
    external fun nativeSetVsyncEnabled(enabled: Boolean)
    external fun nativeSetReduceShaderLoad(reduce: Boolean)
    external fun nativePresentVmFrame(
        surfaceWidth: Int,
        surfaceHeight: Int,
        bottomReservedPx: Int
    ): Boolean

    external fun nativeDispatchGuestTouches(touchFlatArray: FloatArray, pointerCount: Int)
    external fun nativeGetMetal2GlesStats(): String

    // Phase 4: 3-Second Snapshot (snapshot.vm), Game Turbo Clipboard, Quick Input & Screenshot
    external fun nativeSaveSnapshot(snapshotPath: String): String
    external fun nativeLoadSnapshot(
        snapshotPath: String,
        sandboxRoot: String,
        rootfsPath: String,
        verboseBoot: Boolean,
        hostWifiSlirp: Boolean,
        dummyStubs: Boolean,
        watchdog30s: Boolean,
        reduceShaderLoad: Boolean
    ): String

    external fun nativeSendTextInput(utf8Text: String)
    external fun nativeSyncClipboardToGuest(utf8Text: String): Boolean
    external fun nativeReadClipboardFromGuest(): String
    external fun nativeCopyGuestFramebufferRgba(): ByteArray?
}
