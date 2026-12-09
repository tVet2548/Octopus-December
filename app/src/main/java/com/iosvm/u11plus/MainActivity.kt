package com.iosvm.u11plus

import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.iosvm.u11plus.databinding.ActivityMainBinding
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import java.util.Locale

class MainActivity : AppCompatActivity() {
    private lateinit var binding: ActivityMainBinding
    private lateinit var settingsStore: VmSettingsStore
    private lateinit var sandboxRoot: File

    private val uiHandler = Handler(Looper.getMainLooper())
    private val telemetryRunnable = object : Runnable {
        override fun run() {
            refreshTelemetryAndWatchdog()
            uiHandler.postDelayed(this, 1000L)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        settingsStore = VmSettingsStore(this)
        sandboxRoot = File(getExternalFilesDir(null), "ios11_sandbox").apply { mkdirs() }

        val initRc = NativeVmBridge.nativeInitSandbox(sandboxRoot.absolutePath)
        binding.tvSandboxPath.text = sandboxRoot.absolutePath

        bindSettingsSwitches()
        inspectSandboxFirmwareState()
        bindButtons(initRc)
        refreshMiniConsole()
    }

    override fun onResume() {
        super.onResume()
        uiHandler.post(telemetryRunnable)
    }

    override fun onPause() {
        super.onPause()
        uiHandler.removeCallbacks(telemetryRunnable)
    }

    override fun onDestroy() {
        super.onDestroy()
        NativeVmBridge.nativeStopWatchdog()
    }

    private fun bindSettingsSwitches() {
        val s = settingsStore.load()
        binding.swVerboseBoot.isChecked = s.verboseBoot
        binding.swHostWifi.isChecked = s.hostWifiSlirp
        binding.swDummyStubs.isChecked = s.dummyStubsEnabled
        binding.swWatchdog30s.isChecked = s.watchdogAutoAbort30s

        binding.swVerboseBoot.setOnCheckedChangeListener { _, checked ->
            settingsStore.saveVerboseBoot(checked)
        }
        binding.swHostWifi.setOnCheckedChangeListener { _, checked ->
            settingsStore.saveHostWifi(checked)
        }
        binding.swDummyStubs.setOnCheckedChangeListener { _, checked ->
            settingsStore.saveDummyStubs(checked)
        }
        binding.swWatchdog30s.setOnCheckedChangeListener { _, checked ->
            settingsStore.saveWatchdog30s(checked)
        }
    }

    private fun inspectSandboxFirmwareState() {
        val manifestFile = File(sandboxRoot, "sandbox_manifest.json")
        val kernelFile = File(sandboxRoot, "firmware/kernelcache.d10ap.im4p.payload")
        val dtFile = File(sandboxRoot, "firmware/devicetree.d10ap.raw")

        binding.tvIpswStatus.text = if (manifestFile.exists() && kernelFile.exists() && dtFile.exists()) {
            "Đã sẵn sàng firmware iOS 11.4.1 (D10AP) + Dummy Stubs trong Sandbox."
        } else {
            "Chưa chép dữ liệu IPSW vào Sandbox. Bạn vẫn có thể chạy Kiểm Tra Phần Cứng Ảo Phase 1 ngay bây giờ."
        }
    }

    private fun bindButtons(initRc: Int) {
        if (initRc != 0) {
            binding.tvSelfTestReport.text = "Cảnh báo khởi tạo Sandbox VFS: mã lỗi $initRc"
        }

        binding.btnRunSelfTest.setOnClickListener {
            binding.btnRunSelfTest.isEnabled = false
            binding.tvSelfTestReport.text = "Đang kiểm tra phần cứng HTC U11+ (AHardwareBuffer, GLES 3.1, mmap 1.5GB, Rust VFS)..."

            lifecycleScope.launch(Dispatchers.Default) {
                val jsonText = NativeVmBridge.nativeRunHardwareSelfTest(sandboxRoot.absolutePath)
                withContext(Dispatchers.Main) {
                    binding.btnRunSelfTest.isEnabled = true
                    renderSelfTestResult(jsonText)
                    refreshMiniConsole()
                }
            }
        }

        binding.btnOpenDisplay.setOnClickListener {
            startActivity(Intent(this, VmDisplayActivity::class.java))
        }

        binding.btnSnapshot.setOnClickListener {
            val snapDir = File(sandboxRoot, "snapshots").apply { mkdirs() }
            val count = snapDir.listFiles()?.size ?: 0
            AlertDialog.Builder(this)
                .setTitle("Snapshot Trạng Thái VM (3 giây)")
                .setMessage(
                    "Thư mục snapshot đã sẵn sàng tại:\n${snapDir.absolutePath}\n" +
                        "Số bản lưu hiện có: $count.\n" +
                        "Ở Phase 4 (sau khi nối lõi QEMU-iOS ở Phase 2), nút này sẽ lưu/khôi phục trực tiếp RAM 1.5GB + VRAM vào thẳng SpringBoard iOS 11 trong ~3 giây."
                )
                .setPositiveButton("Đóng", null)
                .show()
        }

        binding.btnTestWatchdog.setOnClickListener {
            // Fast deterministic test using 2s warning / 4s hang thresholds to prove real Watchdog timer
            NativeVmBridge.nativeStartWatchdog(2000L, 4000L, 3000L)
            NativeVmBridge.nativeFeedUartLine("iBoot-4076.60.16 D10AP Watchdog heartbeat test")
            binding.tvWatchdogBanner.text =
                "Watchdog đang chạy thử (2s cảnh báo · 4s ngắt treo). Hãy quan sát trạng thái chuyển sau 2s và 4s..."
            refreshMiniConsole()
        }
    }

    private fun renderSelfTestResult(jsonText: String) {
        try {
            val obj = JSONObject(jsonText)
            val ramOk = obj.optBoolean("ramBudgetOk")
            val availMiB = obj.optLong("hostMemAvailableMiB")
            val mmapMiB = obj.optLong("testedGuestMmapMiB")
            val ahbOk = obj.optBoolean("gpuHardwareBufferOk")
            val eglOk = obj.optBoolean("gpuEglZeroCopyOk")
            val glesOk = obj.optBoolean("gpuGles31Ok")
            val cacheOk = obj.optBoolean("gpuShaderCacheOk")
            val renderer = obj.optString("glRenderer")
            val version = obj.optString("glVersion")
            val slirpOk = obj.optBoolean("slirpSocketOk")
            val rustOk = obj.optBoolean("rustSandboxOk")
            val wdOk = obj.optBoolean("watchdogOk")
            val touchOk = obj.optBoolean("touchMapperOk")

            fun tag(ok: Boolean) = if (ok) "ĐẠT" else "LỖI"

            binding.tvSelfTestReport.text = buildString {
                appendLine("[${tag(ramOk)}] Giới hạn RAM 1.5GB (mmap): ${mmapMiB} MiB · Host trống ${availMiB} MiB")
                appendLine("[${tag(ahbOk)}] AHardwareBuffer 750×1334 RGBA8888")
                appendLine("[${tag(eglOk)}] EGLImage Zero-Copy -> GL Texture 2D")
                appendLine("[${tag(glesOk)}] OpenGL ES 3.1 ($renderer · $version)")
                appendLine("[${tag(cacheOk)}] Shader Binary Cache (glGetProgramBinary)")
                appendLine("[${tag(slirpOk)}] Userspace Socket (libslirp 10.0.2.15)")
                appendLine("[${tag(rustOk)}] Rust VFS Sandbox & Mach-O 64-bit")
                appendLine("[${tag(wdOk)}] Watchdog Timer & [${tag(touchOk)}] TouchMapper 3D Touch")
            }.trimEnd()
        } catch (e: Exception) {
            binding.tvSelfTestReport.text = "Lỗi đọc kết quả Self-Test: ${e.message}\n$jsonText"
        }
    }

    private fun refreshTelemetryAndWatchdog() {
        val t = HostTelemetryReader.read(this)
        binding.tvRamTelemetry.text = String.format(
            Locale.US,
            "%d / 1536 MiB",
            t.appUsedRamMiB
        )
        binding.tvThermalFps.text = String.format(
            Locale.US,
            "%.1f°C · 60 Hz",
            t.deviceTempCelsius
        )

        val wdRaw = NativeVmBridge.nativeGetWatchdogStatus()
        val parts = wdRaw.split("|", limit = 5)
        if (parts.size == 5) {
            val stateCode = parts[0].toIntOrNull() ?: 0
            val uartMs = parts[1].toLongOrNull() ?: 0L
            val safeMode = parts[3] == "1"
            val msg = parts[4]
            if (safeMode) {
                settingsStore.saveSafeModeNextBoot(true)
            }
            binding.tvWatchdogBanner.text = String.format(
                Locale.US,
                "Watchdog [%d · UART im %ds]: %s",
                stateCode,
                uartMs / 1000L,
                msg
            )
            val colorRes = when (stateCode) {
                2 -> R.color.miui_status_warn
                3, 4, 5 -> R.color.miui_status_err
                6 -> R.color.miui_status_ok
                else -> R.color.miui_accent_blue
            }
            binding.tvWatchdogBanner.setTextColor(getColor(colorRes))
        }
    }

    private fun refreshMiniConsole() {
        val uartLogs = NativeVmBridge.nativeGetRecentLogs(0, 8)
        val gpuLogs = NativeVmBridge.nativeGetRecentLogs(1, 6)
        val combined = buildString {
            if (uartLogs.isNotBlank()) {
                appendLine("-- UART Kernel --")
                append(uartLogs.trimEnd())
                appendLine()
            }
            if (gpuLogs.isNotBlank()) {
                appendLine("-- Metal2GLES --")
                append(gpuLogs.trimEnd())
            }
        }
        binding.tvMiniConsole.text = combined.ifBlank { "[Chưa có log phiên chạy]" }
    }
}
