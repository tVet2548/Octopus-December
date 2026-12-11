package com.iosvm.u11plus

import android.content.Context
import android.content.pm.PackageManager

data class VmBootSettings(
    val verboseBoot: Boolean,
    val hostWifiSlirp: Boolean,
    val dummyStubsEnabled: Boolean,
    val watchdogAutoAbort30s: Boolean,
    val safeModeNextBoot: Boolean,
    val reduceShaderLoad: Boolean,
    val vsyncEnabled: Boolean,
    val edgeSenseHomeEnabled: Boolean
)

class VmSettingsStore(private val context: Context) {
    private val prefs = context.getSharedPreferences("ios11_vm_prefs", Context.MODE_PRIVATE)

    fun load(): VmBootSettings {
        return VmBootSettings(
            verboseBoot = prefs.getBoolean(KEY_VERBOSE, false),
            hostWifiSlirp = prefs.getBoolean(KEY_WIFI, true),
            dummyStubsEnabled = prefs.getBoolean(KEY_STUBS, true),
            watchdogAutoAbort30s = prefs.getBoolean(KEY_WATCHDOG, true),
            safeModeNextBoot = prefs.getBoolean(KEY_SAFE_MODE, false),
            reduceShaderLoad = prefs.getBoolean(KEY_REDUCE_SHADER, true),
            vsyncEnabled = prefs.getBoolean(KEY_VSYNC_ENABLED, true),
            edgeSenseHomeEnabled = prefs.getBoolean(KEY_EDGE_SENSE_HOME, true)
        )
    }

    /**
     * Automatically clears any `safe_mode_next_boot` persisted from an earlier build's panic
     * when a new APK installation/update is detected so new builds start in normal mode.
     */
    fun clearSafeModeIfApkUpdated(): Boolean {
        val currentUpdateMs = try {
            @Suppress("DEPRECATION")
            context.packageManager.getPackageInfo(context.packageName, 0).lastUpdateTime
        } catch (_: PackageManager.NameNotFoundException) {
            return false
        }
        val recordedUpdateMs = prefs.getLong(KEY_LAST_APK_UPDATE_MS, 0L)
        if (currentUpdateMs != recordedUpdateMs) {
            val wasSafe = prefs.getBoolean(KEY_SAFE_MODE, false)
            prefs.edit()
                .putLong(KEY_LAST_APK_UPDATE_MS, currentUpdateMs)
                .putBoolean(KEY_SAFE_MODE, false)
                .apply()
            return wasSafe
        }
        return false
    }

    fun saveVerboseBoot(enabled: Boolean) = prefs.edit().putBoolean(KEY_VERBOSE, enabled).apply()
    fun saveHostWifi(enabled: Boolean) = prefs.edit().putBoolean(KEY_WIFI, enabled).apply()
    fun saveDummyStubs(enabled: Boolean) = prefs.edit().putBoolean(KEY_STUBS, enabled).apply()
    fun saveWatchdog30s(enabled: Boolean) = prefs.edit().putBoolean(KEY_WATCHDOG, enabled).apply()
    fun saveSafeModeNextBoot(enabled: Boolean) = prefs.edit().putBoolean(KEY_SAFE_MODE, enabled).apply()
    fun saveReduceShaderLoad(enabled: Boolean) = prefs.edit().putBoolean(KEY_REDUCE_SHADER, enabled).apply()
    fun saveVsyncEnabled(enabled: Boolean) = prefs.edit().putBoolean(KEY_VSYNC_ENABLED, enabled).apply()
    fun saveEdgeSenseHome(enabled: Boolean) = prefs.edit().putBoolean(KEY_EDGE_SENSE_HOME, enabled).apply()

    companion object {
        private const val KEY_VERBOSE = "verbose_boot"
        private const val KEY_WIFI = "host_wifi_slirp"
        private const val KEY_STUBS = "dummy_stubs"
        private const val KEY_WATCHDOG = "watchdog_30s"
        private const val KEY_SAFE_MODE = "safe_mode_next_boot"
        private const val KEY_LAST_APK_UPDATE_MS = "last_apk_update_ms"
        private const val KEY_REDUCE_SHADER = "reduce_shader_load"
        private const val KEY_VSYNC_ENABLED = "vsync_enabled"
        private const val KEY_EDGE_SENSE_HOME = "edge_sense_home"
    }
}
