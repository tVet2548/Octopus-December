package com.iosvm.u11plus

import android.view.Surface

object NativeVmBridge {
    init {
        System.loadLibrary("core_sandbox")
        System.loadLibrary("core_vm")
    }

    external fun nativeInitSandbox(sandboxRoot: String): Int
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
}
