package com.iosvm.u11plus

import android.annotation.SuppressLint
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.graphics.Color
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.os.Looper
import android.view.Choreographer
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.SurfaceHolder
import android.view.View
import android.view.WindowManager
import android.view.inputmethod.EditorInfo
import android.widget.Toast
import androidx.activity.OnBackPressedCallback
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.iosvm.u11plus.databinding.ActivityVmDisplayBinding
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import java.util.Locale
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

class VmDisplayActivity : AppCompatActivity(), SurfaceHolder.Callback, Choreographer.FrameCallback {
    private lateinit var binding: ActivityVmDisplayBinding
    private lateinit var settingsStore: VmSettingsStore
    private lateinit var sandboxRoot: File
    private val touchMapper = TouchMapper()

    private lateinit var glThread: HandlerThread
    private lateinit var glHandler: Handler
    private val uiHandler = Handler(Looper.getMainLooper())

    private val frameInFlight = AtomicBoolean(false)
    @Volatile private var surfaceReady = false
    @Volatile private var presenterInitialized = false
    @Volatile private var vsyncEnabled = true
    @Volatile private var reduceShaderLoad = true
    @Volatile private var edgeSenseHomeEnabled = true
    @Volatile private var surfaceWidth = 0
    @Volatile private var surfaceHeight = 0

    private var frameCounter = 0
    private var fpsWindowStartNs = 0L
    @Volatile private var measuredFps = 60
    @Volatile private var cacheHitLabel = "Cache:..."
    @Volatile private var fbStageLabel = "FB:Chờ"
    @Volatile private var guestOwnsFb = false
    @Volatile private var isDisplayAsleep = false
    @Volatile private var guestVolumePercent = 65
    @Volatile private var lastTouchSummary = "Chạm khung hình 750×1334 · Chạm nút iOS cạnh trái để mở Bubble"
    private val hideVolumeHudRunnable = Runnable {
        binding.volumeHudOverlay.visibility = View.GONE
    }

    private val miniLogRefreshRunnable = object : Runnable {
        override fun run() {
            if (binding.miniConsoleOverlay.visibility == View.VISIBLE) {
                val uart = NativeVmBridge.nativeGetRecentLogs(0, 5).trim()
                val gpu = NativeVmBridge.nativeGetRecentLogs(1, 3).trim()
                binding.tvMiniOverlayLogs.text = buildString {
                    if (uart.isNotEmpty()) appendLine(uart)
                    if (gpu.isNotEmpty()) append(gpu)
                }.ifBlank { "[Chờ log UART / Metal2GLES...]" }
            }
            if (binding.gameTurboDrawer.visibility == View.VISIBLE) {
                val t = HostTelemetryReader.read(this@VmDisplayActivity)
                binding.tvGtStatusLine.text = String.format(
                    Locale.US,
                    "D10AP · %d/1536 MiB · %.1f°C · %d FPS",
                    t.appUsedRamMiB,
                    t.deviceTempCelsius,
                    measuredFps
                )
            }
            updateDiagnosticsBannerUi()
            uiHandler.postDelayed(this, 500L)
        }
    }

    private val unlockedRenderLoop = object : Runnable {
        override fun run() {
            if (!surfaceReady || !presenterInitialized || vsyncEnabled) return
            presentOneFrameOnGlThread()
            glHandler.post(this)
        }
    }

    @SuppressLint("ClickableViewAccessibility")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        binding = ActivityVmDisplayBinding.inflate(layoutInflater)
        setContentView(binding.root)
        applyImmersiveFullscreen()

        if (!NativeVmBridge.isNativeLoaded) {
            Toast.makeText(
                this,
                "Thư viện Native VM chưa sẵn sàng: ${NativeVmBridge.nativeLoadError}",
                Toast.LENGTH_LONG
            ).show()
            finish()
            return
        }

        settingsStore = VmSettingsStore(this)
        val baseDir = getExternalFilesDir(null) ?: filesDir
        sandboxRoot = File(baseDir, "ios11_sandbox").apply { mkdirs() }
        // Ensure DualLogger writes early-boot, UART, trap, and runtime logs silently to uart_kernel.log
        NativeVmBridge.nativeInitSandbox(sandboxRoot.absolutePath)
        val prefs = settingsStore.load()
        vsyncEnabled = prefs.vsyncEnabled
        reduceShaderLoad = prefs.reduceShaderLoad
        edgeSenseHomeEnabled = prefs.edgeSenseHomeEnabled

        // Keep all toolbars, handles, and debug banners hidden by default
        binding.tvVmDiagnosticsBanner.visibility = View.GONE
        binding.gameTurboHandle.visibility = View.GONE
        binding.gameTurboDrawer.visibility = View.GONE
        binding.bottomBezelToolbar.visibility = View.GONE
        binding.miniConsoleOverlay.visibility = View.GONE

        glThread = HandlerThread("Metal2GlesRender").apply { start() }
        glHandler = Handler(glThread.looper)

        updateVsyncButtonUi()
        binding.vmSurfaceView.holder.addCallback(this)

        val density = resources.displayMetrics.density
        val leftEdgeThresholdPx = 36f * density
        val swipeOpenThresholdPx = 28f * density
        var trackingLeftEdgeSwipe = false
        var leftEdgeDownX = 0f
        var leftEdgeDownY = 0f
        var leftEdgeOpenedThisGesture = false

        binding.vmSurfaceView.setOnTouchListener { view, event ->
            when (event.actionMasked) {
                MotionEvent.ACTION_DOWN -> {
                    leftEdgeOpenedThisGesture = false
                    trackingLeftEdgeSwipe = (event.pointerCount == 1 && event.x <= leftEdgeThresholdPx)
                    leftEdgeDownX = event.x
                    leftEdgeDownY = event.y
                }
                MotionEvent.ACTION_MOVE -> {
                    if (trackingLeftEdgeSwipe && !leftEdgeOpenedThisGesture && event.pointerCount == 1) {
                        val dx = event.x - leftEdgeDownX
                        val dy = kotlin.math.abs(event.y - leftEdgeDownY)
                        if (dx > swipeOpenThresholdPx && dx > dy * 1.2f) {
                            leftEdgeOpenedThisGesture = true;
                            val cancelEv = MotionEvent.obtain(event)
                            cancelEv.action = MotionEvent.ACTION_CANCEL
                            touchMapper.processMotionEvent(cancelEv, view.width, view.height, 0)
                            cancelEv.recycle()
                            openFloatingControlToolbar()
                            return@setOnTouchListener true
                        }
                    }
                }
                MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                    val consumedBySwipe = leftEdgeOpenedThisGesture
                    trackingLeftEdgeSwipe = false
                    leftEdgeOpenedThisGesture = false
                    if (consumedBySwipe) {
                        return@setOnTouchListener true
                    }
                }
            }

            if (leftEdgeOpenedThisGesture) {
                return@setOnTouchListener true
            }

            if (view.width > 0 && view.height > 0) {
                val samples = touchMapper.processMotionEvent(
                    event = event,
                    surfaceWidth = view.width,
                    surfaceHeight = view.height,
                    bottomReservedPx = 0
                )
                if (samples.isNotEmpty()) {
                    val flat = FloatArray(samples.size * 6)
                    for (i in samples.indices) {
                        val s = samples[i]
                        flat[i * 6 + 0] = s.pointerId.toFloat()
                        flat[i * 6 + 1] = s.guestX
                        flat[i * 6 + 2] = s.guestY
                        flat[i * 6 + 3] = s.forceNormalized
                        flat[i * 6 + 4] = if (s.insideViewport) 1f else 0f
                        flat[i * 6 + 5] = if (s.threeDTouchTriggered) 1f else 0f
                    }
                    NativeVmBridge.nativeDispatchGuestTouches(flat, samples.size)

                    val primary = samples.first()
                    val forceTag = if (primary.threeDTouchTriggered) " · 3D TOUCH!" else ""
                    val regionTag = if (primary.insideViewport) "IOHID" else "Viền đen (bỏ qua)"
                    lastTouchSummary = String.format(
                        Locale.US,
                        "%s (P=%d): (%.0f, %.0f) F=%.2f%s",
                        regionTag,
                        samples.size,
                        primary.guestX,
                        primary.guestY,
                        primary.forceNormalized,
                        forceTag
                    )
                    updateHudText()
                }
            }
            true
        }

        binding.btnVirtualHome.setOnClickListener {
            triggerIosHome("HOME_BUTTON")
        }

        binding.btnToggleVsync.setOnClickListener {
            vsyncEnabled = !vsyncEnabled
            settingsStore.saveVsyncEnabled(vsyncEnabled)
            updateVsyncButtonUi()

            glHandler.post {
                NativeVmBridge.nativeSetVsyncEnabled(vsyncEnabled)
            }
            restartRenderCadence()
            updateHudText()
        }

        binding.btnCloseDisplay.setOnClickListener {
            finish()
        }

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                if (isFloatingControlToolbarVisible()) {
                    closeFloatingControlToolbar()
                } else {
                    isEnabled = false
                    onBackPressedDispatcher.onBackPressed()
                }
            }
        })

        setupGameTurboSidebar()
    }

    @SuppressLint("ClickableViewAccessibility")
    private fun setupGameTurboSidebar() {
        binding.gameTurboHandle.visibility = View.GONE

        binding.btnCloseGameTurbo.setOnClickListener {
            closeFloatingControlToolbar()
        }

        binding.swGtMiniLog.setOnCheckedChangeListener { _, checked ->
            binding.miniConsoleOverlay.visibility = if (checked) View.VISIBLE else View.GONE
        }

        binding.btnCloseMiniConsole.setOnClickListener {
            binding.swGtMiniLog.isChecked = false
            binding.miniConsoleOverlay.visibility = View.GONE
        }

        binding.swGtEdgeSense.isChecked = edgeSenseHomeEnabled
        binding.swGtEdgeSense.setOnCheckedChangeListener { _, checked ->
            edgeSenseHomeEnabled = checked
            settingsStore.saveEdgeSenseHome(checked)
        }

        // Snapshot 3s inside Game Turbo
        binding.btnGtSaveSnapshot.setOnClickListener {
            val snapFile = File(sandboxRoot, "snapshot.vm")
            binding.btnGtSaveSnapshot.isEnabled = false
            lifecycleScope.launch(Dispatchers.IO) {
                val res = NativeVmBridge.nativeSaveSnapshot(snapFile.absolutePath)
                val msg = res.split("|", limit = 5).getOrElse(4) { res }
                withContext(Dispatchers.Main) {
                    binding.btnGtSaveSnapshot.isEnabled = true
                    binding.tvGtStatusLine.text = msg
                    Toast.makeText(this@VmDisplayActivity, msg, Toast.LENGTH_SHORT).show()
                }
            }
        }

        binding.btnGtLoadSnapshot.setOnClickListener {
            val snapFile = File(sandboxRoot, "snapshot.vm")
            val s = settingsStore.load()
            binding.btnGtLoadSnapshot.isEnabled = false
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
                val msg = res.split("|", limit = 5).getOrElse(4) { res }
                withContext(Dispatchers.Main) {
                    binding.btnGtLoadSnapshot.isEnabled = true
                    binding.tvGtStatusLine.text = msg
                    Toast.makeText(this@VmDisplayActivity, msg, Toast.LENGTH_SHORT).show()
                }
            }
        }

        // 2-Way Clipboard Sync
        binding.btnGtPasteToIos.setOnClickListener {
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            val clipText = cm.primaryClip?.getItemAt(0)?.coerceToText(this)?.toString().orEmpty()
            if (clipText.isBlank()) {
                Toast.makeText(this, "Clipboard Android đang trống", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            NativeVmBridge.nativeSyncClipboardToGuest(clipText)
            binding.tvGtStatusLine.text = "Đã dán ${clipText.length} ký tự sang UIPasteboard"
            Toast.makeText(this, "Đã dán từ Android sang iOS 11", Toast.LENGTH_SHORT).show()
        }

        binding.btnGtCopyFromIos.setOnClickListener {
            val guestText = NativeVmBridge.nativeReadClipboardFromGuest()
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipData.newPlainText("iOS11_UIPasteboard", guestText))
            binding.tvGtStatusLine.text = "Đã chép ${guestText.length} ký tự từ iOS về Android"
            Toast.makeText(this, "Đã chép từ iOS sang Clipboard Android", Toast.LENGTH_SHORT).show()
        }

        // Hardware Keys (Power Blackout Toggle + Volume +/-) & Screenshot
        binding.btnGtKeyHome.setOnClickListener { triggerIosHome("HOME_BUTTON") }
        binding.btnGtKeyPower.setOnClickListener {
            NativeVmBridge.nativeSendVirtualKey("POWER_LOCK")
            isDisplayAsleep = !isDisplayAsleep
            applyDisplaySleepStateUi()
            lastTouchSummary = if (isDisplayAsleep) {
                "Nút Nguồn: Đã tắt màn hình iOS (Blackout)"
            } else {
                "Nút Nguồn: Đã bật lại màn hình iOS"
            }
            updateHudText()
        }
        binding.btnGtKeyVolUp.setOnClickListener {
            NativeVmBridge.nativeSendVirtualKey("VOLUME_UP")
            guestVolumePercent = (guestVolumePercent + 10).coerceAtMost(100)
            showVolumeHud()
            lastTouchSummary = "Tăng âm lượng iOS → $guestVolumePercent%"
            updateHudText()
        }
        binding.btnGtKeyVolDown.setOnClickListener {
            NativeVmBridge.nativeSendVirtualKey("VOLUME_DOWN")
            guestVolumePercent = (guestVolumePercent - 10).coerceAtLeast(0)
            showVolumeHud()
            lastTouchSummary = "Giảm âm lượng iOS → $guestVolumePercent%"
            updateHudText()
        }
        updateHardwareBubbleStateText()

        binding.btnGtScreenshot.setOnClickListener {
            lifecycleScope.launch(Dispatchers.IO) {
                val rgba = NativeVmBridge.nativeCopyGuestFramebufferRgba()
                val msg = if (rgba != null) {
                    val outPng = SandboxExportHelper.saveGuestScreenshotPng(sandboxRoot, rgba, 750, 1334)
                    "Đã chụp 750×1334 -> screenshots/${outPng.name}"
                } else {
                    "Chưa lấy được khung hình Linear FB"
                }
                withContext(Dispatchers.Main) {
                    binding.tvGtStatusLine.text = msg
                    Toast.makeText(this@VmDisplayActivity, msg, Toast.LENGTH_SHORT).show()
                }
            }
        }

        // Quick Text Input
        val sendQuickText = {
            val txt = binding.etGtQuickInput.text?.toString().orEmpty()
            if (txt.isNotEmpty()) {
                NativeVmBridge.nativeSendTextInput(txt)
                binding.etGtQuickInput.setText("")
                binding.tvGtStatusLine.text = "Đã gửi lệnh văn bản (${txt.length} ký tự) vào VM"
            }
        }
        binding.btnGtSendInput.setOnClickListener { sendQuickText() }
        binding.etGtQuickInput.setOnEditorActionListener { _, actionId, _ ->
            if (actionId == EditorInfo.IME_ACTION_SEND) {
                sendQuickText()
                true
            } else {
                false
            }
        }

        // Export Logs (.zip)
        val exportLogsAction = {
            lifecycleScope.launch(Dispatchers.IO) {
                val zipFile = SandboxExportHelper.exportLogsZip(sandboxRoot)
                withContext(Dispatchers.Main) {
                    val msg = "Đã xuất log: exports/${zipFile.name}"
                    binding.tvGtStatusLine.text = msg
                    Toast.makeText(this@VmDisplayActivity, msg, Toast.LENGTH_LONG).show()
                }
            }
        }
        binding.btnGtExportZip.setOnClickListener { exportLogsAction() }
        binding.btnMiniExportZip.setOnClickListener { exportLogsAction() }
    }

    private fun isFloatingControlToolbarVisible(): Boolean {
        return binding.gameTurboDrawer.visibility == View.VISIBLE ||
            binding.bottomBezelToolbar.visibility == View.VISIBLE
    }

    private fun openFloatingControlToolbar() {
        binding.gameTurboHandle.visibility = View.GONE
        binding.gameTurboDrawer.visibility = View.VISIBLE
        binding.bottomBezelToolbar.visibility = View.VISIBLE
        updateHudText()
    }

    private fun closeFloatingControlToolbar() {
        binding.gameTurboDrawer.visibility = View.GONE
        binding.bottomBezelToolbar.visibility = View.GONE
        binding.gameTurboHandle.visibility = View.GONE
    }

    private fun toggleFloatingControlToolbar() {
        if (isFloatingControlToolbarVisible()) {
            closeFloatingControlToolbar()
        } else {
            openFloatingControlToolbar()
        }
    }

    private fun applyDisplaySleepStateUi() {
        binding.screenBlackoutOverlay.visibility = if (isDisplayAsleep) View.VISIBLE else View.GONE
        binding.btnGtKeyPower.text = if (isDisplayAsleep) "Bật màn (Nguồn)" else "Tắt màn (Nguồn)"
        binding.btnGtKeyPower.setTextColor(
            Color.parseColor(if (isDisplayAsleep) "#4FD1C5" else "#FFFFFF")
        )
        updateHardwareBubbleStateText()
        updateDiagnosticsBannerUi()
    }

    private fun showVolumeHud() {
        binding.tvVolumeHud.text = "Âm lượng iOS: $guestVolumePercent%"
        binding.pbVolumeHud.progress = guestVolumePercent
        binding.volumeHudOverlay.visibility = View.VISIBLE
        uiHandler.removeCallbacks(hideVolumeHudRunnable)
        uiHandler.postDelayed(hideVolumeHudRunnable, 1600L)
        updateHardwareBubbleStateText()
    }

    private fun updateHardwareBubbleStateText() {
        val powerStr = if (isDisplayAsleep) "Tắt (Blackout)" else "Bật"
        binding.tvGtHardwareState.text = "Màn hình: $powerStr · Âm lượng: $guestVolumePercent%"
    }

    private fun updateDiagnosticsBannerUi() {
        try {
            val vmSt = JSONObject(NativeVmBridge.nativeGetD10ApStatusJson())
            guestOwnsFb = vmSt.optBoolean("guestOwnsFramebuffer")
        } catch (_: Throwable) {
            // Keep prior state
        }
        // Keep the display unobstructed; full diagnostics are silently recorded to uart_kernel.log.
        binding.tvVmDiagnosticsBanner.visibility = View.GONE
    }

    private fun triggerIosHome(keyTag: String) {
        NativeVmBridge.nativeSendVirtualKey(keyTag)
        lastTouchSummary = if (keyTag == "EDGE_SENSE_HOME") {
            "HTC U11+ Edge Sense → Toolbar"
        } else {
            "Đã gửi nút Home iOS 11 (AIC GPIO IRQ)"
        }
        updateHudText()
    }

    override fun dispatchKeyEvent(event: KeyEvent): Boolean {
        if (edgeSenseHomeEnabled && event.action == KeyEvent.ACTION_DOWN) {
            if (event.keyCode == KeyEvent.KEYCODE_ASSIST ||
                event.keyCode == KeyEvent.KEYCODE_CAMERA ||
                event.keyCode == KeyEvent.KEYCODE_HEADSETHOOK
            ) {
                toggleFloatingControlToolbar()
                return true
            }
        }
        return super.dispatchKeyEvent(event)
    }

    private fun updateVsyncButtonUi() {
        if (vsyncEnabled) {
            binding.btnToggleVsync.setText(R.string.btn_vsync_on)
            binding.btnToggleVsync.setTextColor(Color.parseColor("#4FD1C5"))
        } else {
            binding.btnToggleVsync.setText(R.string.btn_vsync_off)
            binding.btnToggleVsync.setTextColor(Color.parseColor("#FFB74D"))
        }
    }

    private fun restartRenderCadence() {
        Choreographer.getInstance().removeFrameCallback(this)
        glHandler.removeCallbacks(unlockedRenderLoop)
        fpsWindowStartNs = System.nanoTime()
        frameCounter = 0

        if (!surfaceReady) return
        if (vsyncEnabled) {
            Choreographer.getInstance().postFrameCallback(this)
        } else {
            glHandler.post(unlockedRenderLoop)
        }
    }

    private fun presentOneFrameOnGlThread() {
        if (!surfaceReady || !presenterInitialized || surfaceWidth <= 0 || surfaceHeight <= 0) return
        val presented = NativeVmBridge.nativePresentVmFrame(surfaceWidth, surfaceHeight, 0)
        if (presented) {
            val nowNs = System.nanoTime()
            frameCounter++
            if (fpsWindowStartNs == 0L) fpsWindowStartNs = nowNs
            val elapsedNs = nowNs - fpsWindowStartNs
            if (elapsedNs >= 1_000_000_000L) {
                measuredFps = ((frameCounter * 1_000_000_000L) / elapsedNs).toInt()
                frameCounter = 0
                fpsWindowStartNs = nowNs
                try {
                    val m2g = JSONObject(NativeVmBridge.nativeGetMetal2GlesStats())
                    val hit = m2g.optBoolean("cacheHit")
                    val entries = m2g.optInt("cacheEntries")
                    cacheHitLabel = if (hit) "Cache:HIT($entries)" else "Cache:NEW($entries)"

                    val vmSt = JSONObject(NativeVmBridge.nativeGetD10ApStatusJson())
                    val guestFb = vmSt.optBoolean("guestOwnsFramebuffer")
                    val stubs = vmSt.optInt("stubbedServicesCount")
                    val wifiOn = vmSt.optBoolean("slirpEnabled")
                    fbStageLabel = buildString {
                        append(if (guestFb) "GuestFB" else "FB:Chờ")
                        if (stubs > 0) append(" · Stubs:$stubs")
                        if (wifiOn) append(" · Wi-Fi")
                    }
                } catch (_: Exception) {
                    // Ignore transient JSON error
                }
                runOnUiThread {
                    updateHudText()
                    updateDiagnosticsBannerUi()
                }
            }
        }
    }

    override fun surfaceCreated(holder: SurfaceHolder) {
        surfaceReady = true
    }

    override fun surfaceChanged(holder: SurfaceHolder, format: Int, width: Int, height: Int) {
        surfaceWidth = width
        surfaceHeight = height
        if (width <= 0 || height <= 0) return

        val surface = holder.surface
        glHandler.post {
            presenterInitialized = NativeVmBridge.nativeInitDisplaySurface(
                surface = surface,
                sandboxRoot = sandboxRoot.absolutePath,
                vsyncEnabled = vsyncEnabled,
                reduceShaderLoad = reduceShaderLoad
            )
            if (presenterInitialized) {
                presentOneFrameOnGlThread()
                runOnUiThread { restartRenderCadence() }
            }
        }
    }

    override fun surfaceDestroyed(holder: SurfaceHolder) {
        surfaceReady = false
        Choreographer.getInstance().removeFrameCallback(this)
        glHandler.removeCallbacks(unlockedRenderLoop)
        val latch = CountDownLatch(1)
        glHandler.post {
            presenterInitialized = false
            NativeVmBridge.nativeReleaseDisplaySurface()
            latch.countDown()
        }
        try {
            latch.await(500L, TimeUnit.MILLISECONDS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        }
    }

    override fun doFrame(frameTimeNanos: Long) {
        if (!surfaceReady || !vsyncEnabled) return
        if (presenterInitialized && frameInFlight.compareAndSet(false, true)) {
            glHandler.post {
                try {
                    presentOneFrameOnGlThread()
                } finally {
                    frameInFlight.set(false)
                }
            }
        }
        Choreographer.getInstance().postFrameCallback(this)
    }

    private fun updateHudText() {
        val telemetry = HostTelemetryReader.read(this)
        val syncTag = if (vsyncEnabled) "VSync" else "Free"
        binding.tvDisplayHud.text = String.format(
            Locale.US,
            "750×1334 · %s · %d FPS (%s) · %s · %d MiB\n%s",
            fbStageLabel,
            measuredFps,
            syncTag,
            cacheHitLabel,
            telemetry.appUsedRamMiB,
            lastTouchSummary
        )
    }

    @Suppress("DEPRECATION")
    private fun applyImmersiveFullscreen() {
        window.decorView.systemUiVisibility = (
            View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY
                or View.SYSTEM_UI_FLAG_LAYOUT_STABLE
                or View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION
                or View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN
                or View.SYSTEM_UI_FLAG_HIDE_NAVIGATION
                or View.SYSTEM_UI_FLAG_FULLSCREEN
        )
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) {
            applyImmersiveFullscreen()
        }
    }

    private fun autoSaveSnapshotOnPause() {
        if (!::sandboxRoot.isInitialized || !NativeVmBridge.isNativeLoaded) return
        val snapFile = File(sandboxRoot, "snapshot.vm")
        val latch = CountDownLatch(1)
        Thread({
            try {
                NativeVmBridge.nativeSaveSnapshot(snapFile.absolutePath)
            } catch (_: Throwable) {
                // Silent auto-save: failure is non-fatal and logged natively
            } finally {
                latch.countDown()
            }
        }, "VmAutoSavePause").start()
        try {
            latch.await(1500L, TimeUnit.MILLISECONDS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        }
    }

    override fun onResume() {
        super.onResume()
        applyImmersiveFullscreen()
        uiHandler.post(miniLogRefreshRunnable)
        if (surfaceReady && presenterInitialized) {
            restartRenderCadence()
        }
    }

    override fun onPause() {
        super.onPause()
        uiHandler.removeCallbacks(miniLogRefreshRunnable)
        uiHandler.removeCallbacks(hideVolumeHudRunnable)
        Choreographer.getInstance().removeFrameCallback(this)
        glHandler.removeCallbacks(unlockedRenderLoop)
        autoSaveSnapshotOnPause()
    }

    override fun onDestroy() {
        super.onDestroy()
        if (::glThread.isInitialized) {
            glThread.quitSafely()
        }
    }
}
