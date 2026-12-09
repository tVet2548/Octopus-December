package com.iosvm.u11plus

import android.app.ActivityManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.BatteryManager
import android.os.Debug
import android.os.Process

data class HostTelemetry(
    val appUsedRamMiB: Long,
    val hostAvailRamMiB: Long,
    val deviceTempCelsius: Float
)

object HostTelemetryReader {
    fun read(context: Context): HostTelemetry {
        val am = context.getSystemService(Context.ACTIVITY_SERVICE) as ActivityManager
        val memInfo = ActivityManager.MemoryInfo()
        am.getMemoryInfo(memInfo)

        val pids = intArrayOf(Process.myPid())
        val procMem = am.getProcessMemoryInfo(pids)
        val totalPssKb = if (procMem.isNotEmpty()) procMem[0].totalPss.toLong() else 0L
        val nativeHeapMiB = Debug.getNativeHeapAllocatedSize() / (1024L * 1024L)
        val appUsedMiB = maxOf(totalPssKb / 1024L, nativeHeapMiB)

        val availMiB = memInfo.availMem / (1024L * 1024L)

        val batteryIntent = context.registerReceiver(
            null,
            IntentFilter(Intent.ACTION_BATTERY_CHANGED)
        )
        val tenthsC = batteryIntent?.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, 320) ?: 320
        val tempC = tenthsC / 10.0f

        return HostTelemetry(
            appUsedRamMiB = appUsedMiB,
            hostAvailRamMiB = availMiB,
            deviceTempCelsius = tempC
        )
    }
}
