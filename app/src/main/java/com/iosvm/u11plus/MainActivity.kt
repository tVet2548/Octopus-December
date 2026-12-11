package com.iosvm.u11plus

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.View
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.iosvm.u11plus.databinding.ActivityMainBinding
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import java.io.PrintWriter
import java.io.StringWriter
import java.util.Locale

class MainActivity : AppCompatActivity() {
    private lateinit var binding: ActivityMainBinding
    private lateinit var settingsStore: VmSettingsStore
    private lateinit var sandboxRoot: File

    private val importArchiveLauncher = registerForActivityResult(
        ActivityResultContracts.OpenMultipleDocuments()
    ) { uris ->
        if (uris.isNullOrEmpty()) return@registerForActivityResult
        startArchiveImport(uris)
    }

    private val importFolderLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocumentTree()
    ) { treeUri ->
        if (treeUri == null) return@registerForActivityResult
        startFolderImport(treeUri)
    }

    private val uiHandler = Handler(Looper.getMainLooper())
    private val telemetryRunnable = object : Runnable {
        override fun run() {
            refreshTelemetryAndWatchdog()
            refreshMiniConsole()
            uiHandler.postDelayed(this, 500L)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        settingsStore = VmSettingsStore(this)
        settingsStore.clearSafeModeIfApkUpdated()
        val baseDir = getExternalFilesDir(null) ?: filesDir
        sandboxRoot = File(baseDir, "ios11_sandbox").apply { mkdirs() }
        installCrashRecorder()

        val initRc = if (NativeVmBridge.isNativeLoaded) {
            NativeVmBridge.nativeInitSandbox(sandboxRoot.absolutePath)
        } else {
            -100
        }
        binding.tvSandboxPath.text = sandboxRoot.absolutePath

        bindSettingsSwitches()
        inspectSandboxFirmwareState()
        bindButtons(initRc)
        surfaceLastCrashIfAny()
        refreshMiniConsole()
    }

    override fun onResume() {
        super.onResume()
        inspectSandboxFirmwareState()
        uiHandler.post(telemetryRunnable)
    }

    override fun onPause() {
        super.onPause()
        uiHandler.removeCallbacks(telemetryRunnable)
    }

    override fun onDestroy() {
        super.onDestroy()
        if (isFinishing && NativeVmBridge.isNativeLoaded) {
            NativeVmBridge.nativeStopD10ApVm()
            NativeVmBridge.nativeStopWatchdog()
        }
    }

    private fun installCrashRecorder() {
        val prevHandler = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            try {
                val logsDir = File(sandboxRoot, "logs").apply { mkdirs() }
                val sw = StringWriter()
                throwable.printStackTrace(PrintWriter(sw))
                File(logsDir, "crash_last.txt").writeText(
                    "Thread: ${thread.name}\n$sw",
                    Charsets.UTF_8
                )
            } catch (_: Throwable) {
                // Ignore secondary logging failures during crash
            }
            prevHandler?.uncaughtException(thread, throwable)
        }
    }

    private fun surfaceLastCrashIfAny() {
        val loadErr = NativeVmBridge.nativeLoadError
        if (loadErr != null) {
            binding.tvSelfTestReport.text =
                "Cảnh báo thư viện C++/Rust Native chưa nạp được:\n$loadErr"
            return
        }
        val crashFile = File(sandboxRoot, "logs/crash_last.txt")
        if (crashFile.exists()) {
            val preview = crashFile.readText(Charsets.UTF_8).lineSequence().take(8).joinToString("\n")
            binding.tvSelfTestReport.text = "Ghi nhận lỗi phiên trước (logs/crash_last.txt):\n$preview"
            crashFile.delete()
        }
    }

    private fun bindSettingsSwitches() {
        val s = settingsStore.load()
        binding.swVerboseBoot.isChecked = s.verboseBoot
        binding.swHostWifi.isChecked = s.hostWifiSlirp
        binding.swDummyStubs.isChecked = s.dummyStubsEnabled
        binding.swWatchdog30s.isChecked = s.watchdogAutoAbort30s
        binding.swVsyncEnabled.isChecked = s.vsyncEnabled
        binding.swReduceShader.isChecked = s.reduceShaderLoad
        binding.swEdgeSense.isChecked = s.edgeSenseHomeEnabled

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
        binding.swVsyncEnabled.setOnCheckedChangeListener { _, checked ->
            settingsStore.saveVsyncEnabled(checked)
            if (NativeVmBridge.isNativeLoaded) {
                NativeVmBridge.nativeSetVsyncEnabled(checked)
            }
        }
        binding.swReduceShader.setOnCheckedChangeListener { _, checked ->
            settingsStore.saveReduceShaderLoad(checked)
            if (NativeVmBridge.isNativeLoaded) {
                NativeVmBridge.nativeSetReduceShaderLoad(checked)
            }
        }
        binding.swEdgeSense.setOnCheckedChangeListener { _, checked ->
            settingsStore.saveEdgeSenseHome(checked)
        }
    }

    private fun inspectSandboxFirmwareState() {
        if (!NativeVmBridge.isNativeLoaded) {
            binding.tvIpswStatus.text =
                "Native engine chưa sẵn sàng nên chưa thể xác thực Mach-O / DeviceTree / RootFS."
            binding.tvIpswStatus.setTextColor(getColor(R.color.miui_status_err))
            return
        }

        try {
            val obj = JSONObject(NativeVmBridge.nativeInspectIosSandbox(sandboxRoot.absolutePath))
            val kernelReal = obj.optBoolean("kernelRealMacho")
            val kernelSrc = obj.optString("kernelSourceFile").ifBlank { "chưa có" }
            val kernelDetail = obj.optString("kernelDetail")
            val dtValid = obj.optBoolean("deviceTreeValid")
            val dtModel = obj.optString("deviceTreeModel")
            val dtFmt = obj.optString("deviceTreeFormat")
            val rootfsPresent = obj.optBoolean("rootfsPresent")
            val rootfsRaw = obj.optBoolean("rootfsRawReady")
            val rootfsFile = obj.optString("rootfsFile").ifBlank { "ios11_rootfs.img" }
            val rootfsFmt = obj.optString("rootfsFormat")
            val rootfsMiB = obj.optLong("rootfsBytes") / (1024L * 1024L)
            val setupBypass = obj.optBoolean("setupBypassReady")
            val overridesCount = obj.optInt("paravirtOverridesCount")
            val readyToBoot = obj.optBoolean("readyToBoot")
            val summary = obj.optString("summaryVi")

            binding.tvIpswStatus.text = buildString {
                appendLine(summary)
                appendLine("• Kernel: $kernelSrc -> $kernelDetail")
                appendLine(
                    if (dtValid) "• DeviceTree: Hợp lệ (${dtModel.ifBlank { dtFmt }})"
                    else "• DeviceTree: $dtFmt"
                )
                appendLine(
                    when {
                        !rootfsPresent -> "• RootFS: Chưa có ios11_rootfs.img / rootfs.img / disk0.img"
                        rootfsRaw -> "• RootFS ($rootfsFile): $rootfsFmt ($rootfsMiB MiB)"
                        else -> "• RootFS ($rootfsFile): $rootfsFmt ($rootfsMiB MiB — cần xả DMG sang GPT/HFS+/APFS)"
                    }
                )
                append(
                    "• Setup Bypass (purplebuddy): ${if (setupBypass) "ĐÃ BẬT" else "Chưa"} · Paravirt Mach-O: $overridesCount"
                )
            }
            val colorRes = when {
                readyToBoot && kernelReal -> R.color.miui_status_ok
                obj.optBoolean("kernelNeedsProcessing") || (rootfsPresent && !rootfsRaw) -> R.color.miui_status_warn
                else -> R.color.miui_text_primary
            }
            binding.tvIpswStatus.setTextColor(getColor(colorRes))
        } catch (e: Exception) {
            binding.tvIpswStatus.text = "Lỗi kiểm tra Sandbox: ${e.message}"
        }
    }

    private fun setImportButtonsEnabled(enabled: Boolean) {
        binding.btnImportArchive.isEnabled = enabled
        binding.btnImportFolder.isEnabled = enabled
        binding.btnProcessIosFiles.isEnabled = enabled
    }

    private fun startArchiveImport(uris: List<Uri>) {
        setImportButtonsEnabled(false)
        binding.progressImportArchive.visibility = View.VISIBLE
        binding.progressImportArchive.progress = 2
        binding.tvImportStatus.text = "Đang chuẩn bị đọc ${uris.size} tệp đã chọn..."

        lifecycleScope.launch(Dispatchers.IO) {
            val result = SandboxArchiveImporter.importUrisIntoSandbox(
                context = applicationContext,
                uris = uris,
                sandboxRoot = sandboxRoot
            ) { pct, msgVi ->
                uiHandler.post {
                    binding.progressImportArchive.progress = pct
                    binding.tvImportStatus.text = msgVi
                }
            }

            withContext(Dispatchers.Main) {
                setImportButtonsEnabled(true)
                binding.progressImportArchive.visibility = View.GONE
                binding.tvImportStatus.text = result.summaryVi
                binding.tvSelfTestReport.text = result.summaryVi
                inspectSandboxFirmwareState()
                refreshMiniConsole()
            }
        }
    }

    private fun startFolderImport(treeUri: Uri) {
        setImportButtonsEnabled(false)
        binding.progressImportArchive.visibility = View.VISIBLE
        binding.progressImportArchive.progress = 4
        binding.tvImportStatus.text = "Đang nhập thư mục iOS đã giải nén..."

        lifecycleScope.launch(Dispatchers.IO) {
            val result = SandboxArchiveImporter.importTreeUriIntoSandbox(
                context = applicationContext,
                treeUri = treeUri,
                sandboxRoot = sandboxRoot
            ) { pct, msgVi ->
                uiHandler.post {
                    binding.progressImportArchive.progress = pct
                    binding.tvImportStatus.text = msgVi
                }
            }

            withContext(Dispatchers.Main) {
                setImportButtonsEnabled(true)
                binding.progressImportArchive.visibility = View.GONE
                binding.tvImportStatus.text = result.summaryVi
                binding.tvSelfTestReport.text = result.summaryVi
                inspectSandboxFirmwareState()
                refreshMiniConsole()
            }
        }
    }

    private fun bindButtons(initRc: Int) {
        if (initRc != 0 && NativeVmBridge.isNativeLoaded) {
            binding.tvSelfTestReport.text = "Cảnh báo khởi tạo Sandbox VFS: mã lỗi $initRc"
        }

        binding.btnImportArchive.setOnClickListener {
            importArchiveLauncher.launch(arrayOf("*/*"))
        }

        binding.btnImportFolder.setOnClickListener {
            importFolderLauncher.launch(null)
        }

        binding.btnProcessIosFiles.setOnClickListener {
            if (!NativeVmBridge.isNativeLoaded) {
                binding.tvSelfTestReport.text = "Native library chưa sẵn sàng: ${NativeVmBridge.nativeLoadError}"
                return@setOnClickListener
            }
            setImportButtonsEnabled(false)
            binding.tvImportStatus.text = "Đang giải nén/kiểm tra Mach-O, DeviceTree và RootFS trong Sandbox..."

            lifecycleScope.launch(Dispatchers.IO) {
                NativeVmBridge.nativeInitSandbox(sandboxRoot.absolutePath)
                val jsonText = NativeVmBridge.nativeProcessIosSandbox(sandboxRoot.absolutePath)
                val summary = try {
                    JSONObject(jsonText).optString("summaryVi").ifBlank { jsonText }
                } catch (_: Throwable) {
                    jsonText
                }
                withContext(Dispatchers.Main) {
                    setImportButtonsEnabled(true)
                    binding.tvImportStatus.text = summary
                    binding.tvSelfTestReport.text = summary
                    inspectSandboxFirmwareState()
                    refreshMiniConsole()
                }
            }
        }

        binding.btnBootXnu.setOnClickListener {
            if (!NativeVmBridge.isNativeLoaded) {
                binding.tvSelfTestReport.text = "Không thể khởi chạy VM: ${NativeVmBridge.nativeLoadError}"
                return@setOnClickListener
            }
            val s = settingsStore.load()
            binding.btnBootXnu.isEnabled = false
            binding.tvSelfTestReport.text = "Đang nạp ARM64 Mach-O XNU kernelcache thật (1.5GB mmap, AIC, UART0, libslirp)..."

            lifecycleScope.launch(Dispatchers.Default) {
                val rootfsFilePath = SandboxArchiveImporter.findRootfsFile(sandboxRoot)?.absolutePath.orEmpty()
                val started = NativeVmBridge.nativeStartD10ApVm(
                    sandboxRoot = sandboxRoot.absolutePath,
                    rootfsPath = rootfsFilePath,
                    verboseBoot = s.verboseBoot,
                    hostWifiSlirp = s.hostWifiSlirp,
                    dummyStubs = s.dummyStubsEnabled,
                    watchdog30s = s.watchdogAutoAbort30s,
                    safeMode = s.safeModeNextBoot,
                    reduceShaderLoad = s.reduceShaderLoad
                )
                val vmStatusJson = NativeVmBridge.nativeGetD10ApStatusJson()
                withContext(Dispatchers.Main) {
                    binding.btnBootXnu.isEnabled = true
                    if (started) {
                        if (s.safeModeNextBoot) {
                            settingsStore.saveSafeModeNextBoot(false)
                        }
                        binding.tvSelfTestReport.text =
                            "Đã nạp và khởi chạy nhân XNU thật (${if (s.verboseBoot) "-v" else "standard"}). Đang mở Khung Hình 750×1334 (hiển thị pixel thật từ 0x850000000)."
                        startActivity(Intent(this@MainActivity, VmDisplayActivity::class.java))
                    } else {
                        val lastErr = try {
                            JSONObject(vmStatusJson).optString("lastError")
                        } catch (_: Throwable) {
                            ""
                        }.ifBlank { "Không nạp được ARM64 Mach-O XNU kernelcache hợp lệ." }
                        binding.tvSelfTestReport.text = "Từ chối khởi chạy (không dùng kernel giả):\n$lastErr"
                    }
                    refreshTelemetryAndWatchdog()
                    refreshMiniConsole()
                }
            }
        }

        binding.btnStopVm.setOnClickListener {
            if (!NativeVmBridge.isNativeLoaded) return@setOnClickListener
            NativeVmBridge.nativeStopD10ApVm()
            binding.tvSelfTestReport.text = "Đã dừng máy ảo D10AP và giải phóng RAM 1.5GB an toàn."
            refreshTelemetryAndWatchdog()
            refreshMiniConsole()
        }

        binding.btnRunSelfTest.setOnClickListener {
            if (!NativeVmBridge.isNativeLoaded) {
                binding.tvSelfTestReport.text = "Native library chưa sẵn sàng: ${NativeVmBridge.nativeLoadError}"
                return@setOnClickListener
            }
            binding.btnRunSelfTest.isEnabled = false
            binding.tvSelfTestReport.text =
                "Đang kiểm tra phần cứng HTC U11+ (AHardwareBuffer, GLES 3.1, mmap 1.5GB, libslirp, Rust VFS)..."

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
            if (!NativeVmBridge.isNativeLoaded) {
                binding.tvSelfTestReport.text = "Native library chưa sẵn sàng: ${NativeVmBridge.nativeLoadError}"
                return@setOnClickListener
            }
            startActivity(Intent(this, VmDisplayActivity::class.java))
        }

        binding.btnTestSlirp.setOnClickListener {
            if (!NativeVmBridge.isNativeLoaded) return@setOnClickListener
            lifecycleScope.launch(Dispatchers.Default) {
                val res = NativeVmBridge.nativeTestSlirpNat()
                withContext(Dispatchers.Main) {
                    binding.tvSelfTestReport.text = "Kiểm tra Wi-Fi Userspace: $res"
                    refreshMiniConsole()
                }
            }
        }

        binding.btnSaveSnapshot.setOnClickListener {
            if (!NativeVmBridge.isNativeLoaded) return@setOnClickListener
            val snapFile = File(sandboxRoot, "snapshot.vm")
            binding.btnSaveSnapshot.isEnabled = false
            binding.tvSelfTestReport.text = "Đang đóng băng trạng thái CPU + RAM + Framebuffer xuống snapshot.vm..."
            lifecycleScope.launch(Dispatchers.IO) {
                val res = NativeVmBridge.nativeSaveSnapshot(snapFile.absolutePath)
                val parts = res.split("|", limit = 5)
                val msg = if (parts.size == 5) parts[4] else res
                withContext(Dispatchers.Main) {
                    binding.btnSaveSnapshot.isEnabled = true
                    binding.tvSelfTestReport.text = msg
                    refreshTelemetryAndWatchdog()
                    refreshMiniConsole()
                }
            }
        }

        binding.btnLoadSnapshot.setOnClickListener {
            if (!NativeVmBridge.isNativeLoaded) return@setOnClickListener
            val snapFile = File(sandboxRoot, "snapshot.vm")
            val s = settingsStore.load()
            binding.btnLoadSnapshot.isEnabled = false
            binding.tvSelfTestReport.text = "Đang khôi phục tức thì snapshot.vm vào iOS 11..."
            lifecycleScope.launch(Dispatchers.IO) {
                val rootfsFilePath = SandboxArchiveImporter.findRootfsFile(sandboxRoot)?.absolutePath.orEmpty()
                val res = NativeVmBridge.nativeLoadSnapshot(
                    snapshotPath = snapFile.absolutePath,
                    sandboxRoot = sandboxRoot.absolutePath,
                    rootfsPath = rootfsFilePath,
                    verboseBoot = s.verboseBoot,
                    hostWifiSlirp = s.hostWifiSlirp,
                    dummyStubs = s.dummyStubsEnabled,
                    watchdog30s = s.watchdogAutoAbort30s,
                    reduceShaderLoad = s.reduceShaderLoad
                )
                val parts = res.split("|", limit = 5)
                val msg = if (parts.size == 5) parts[4] else res
                withContext(Dispatchers.Main) {
                    binding.btnLoadSnapshot.isEnabled = true
                    binding.tvSelfTestReport.text = msg
                    refreshTelemetryAndWatchdog()
                    refreshMiniConsole()
                }
            }
        }

        binding.btnTestWatchdog.setOnClickListener {
            if (!NativeVmBridge.isNativeLoaded) return@setOnClickListener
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
            val slirpDetail = obj.optString("slirpDetail")
            val rustOk = obj.optBoolean("rustSandboxOk")
            val wdOk = obj.optBoolean("watchdogOk")
            val touchOk = obj.optBoolean("touchMapperOk")

            fun tag(ok: Boolean) = if (ok) "ĐẠT" else "LỖI"

            binding.tvSelfTestReport.text = buildString {
                appendLine("[${tag(ramOk)}] Giới hạn RAM 1.5GB (mmap): $mmapMiB MiB · Host trống $availMiB MiB")
                appendLine("[${tag(ahbOk)}] AHardwareBuffer 750×1334 RGBA8888")
                appendLine("[${tag(eglOk)}] EGLImage Zero-Copy -> GL Texture 2D")
                appendLine("[${tag(glesOk)}] OpenGL ES 3.1 ($renderer · $version)")
                appendLine("[${tag(cacheOk)}] Shader Binary Cache (glGetProgramBinary)")
                appendLine("[${tag(slirpOk)}] $slirpDetail")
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
        val s = settingsStore.load()
        binding.tvThermalFps.text = String.format(
            Locale.US,
            "%.1f°C · %s",
            t.deviceTempCelsius,
            if (s.vsyncEnabled) "VSync 60Hz" else "Unlocked"
        )

        if (!NativeVmBridge.isNativeLoaded) {
            binding.tvVmRuntimeBanner.text = "Native Engine: Chưa nạp (${NativeVmBridge.nativeLoadError ?: "unknown"})"
            return
        }

        try {
            val vmObj = JSONObject(NativeVmBridge.nativeGetD10ApStatusJson())
            val running = vmObj.optBoolean("running")
            val insns = vmObj.optLong("instructionsExecuted")
            val uartLines = vmObj.optLong("uartLinesEmitted")
            val guestFb = vmObj.optBoolean("guestOwnsFramebuffer")
            val fbWrites = vmObj.optLong("guestFbWrites")
            val guestPc = vmObj.optString("guestPc")
            val mmuOn = vmObj.optBoolean("mmuEnabled")
            val fmt = vmObj.optString("sourceFormat")
            val stubsCount = vmObj.optInt("stubbedServicesCount")
            val savedMiB = vmObj.optInt("estimatedRamSavedMiB")
            val slirpIp = vmObj.optString("slirpGuestIp")
            val haltReason = vmObj.optString("haltReason")
            val unOp = vmObj.optString("unhandledOpcode")
            val unPc = vmObj.optString("unhandledOpcodePc")

            binding.tvVmRuntimeBanner.text = if (running) {
                val fbTag = if (guestFb) "GuestFB Active ($fbWrites W)" else "Chờ Guest FB"
                String.format(
                    Locale.US,
                    "D10AP (%s · PC=%s · MMU:%s): %d insns · %s · Stubs:%d (-%dMiB) · Wi-Fi %s",
                    fmt, guestPc, if (mmuOn) "ON" else "OFF", insns, fbTag, stubsCount, savedMiB, slirpIp
                )
            } else if (haltReason.isNotBlank()) {
                val opTag = if (unOp.isNotBlank()) " [$unOp @ $unPc]" else ""
                "D10AP Dừng ($haltReason$opTag) · PC=$guestPc · $insns insns"
            } else {
                String.format(
                    Locale.US,
                    "D10AP CPU: Đang tắt · %d UART · libslirp %s",
                    uartLines, slirpIp
                )
            }
        } catch (_: Exception) {
            // Keep prior banner if JSON not yet populated
        }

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
        if (!NativeVmBridge.isNativeLoaded) {
            binding.tvMiniConsole.text = "[Native Engine chưa sẵn sàng: ${NativeVmBridge.nativeLoadError}]"
            return
        }
        val uartLogs = NativeVmBridge.nativeGetRecentLogs(0, 14)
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
