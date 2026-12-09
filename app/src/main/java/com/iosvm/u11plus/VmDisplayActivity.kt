package com.iosvm.u11plus

import android.annotation.SuppressLint
import android.os.Bundle
import android.view.Choreographer
import android.view.SurfaceHolder
import androidx.appcompat.app.AppCompatActivity
import com.iosvm.u11plus.databinding.ActivityVmDisplayBinding
import java.util.Locale

class VmDisplayActivity : AppCompatActivity(), SurfaceHolder.Callback, Choreographer.FrameCallback {
    private lateinit var binding: ActivityVmDisplayBinding
    private val touchMapper = TouchMapper()

    private var surfaceReady = false
    private var surfaceWidth = 0
    private var surfaceHeight = 0
    private var frameCounter = 0
    private var fpsWindowStartNs = 0L
    private var measuredFps = 60
    private var lastTouchSummary = "Chạm vào khung hình 750×1334"

    @SuppressLint("ClickableViewAccessibility")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityVmDisplayBinding.inflate(layoutInflater)
        setContentView(binding.root)

        binding.vmSurfaceView.holder.addCallback(this)

        binding.vmSurfaceView.setOnTouchListener { view, event ->
            if (view.width > 0 && view.height > 0) {
                val samples = touchMapper.processMotionEvent(
                    event = event,
                    surfaceWidth = view.width,
                    surfaceHeight = view.height,
                    bottomReservedPx = 0 // Bottom bezel toolbar sits outside SurfaceView bounds
                )
                val primary = samples.firstOrNull()
                if (primary != null) {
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
            NativeVmBridge.nativeFeedUartLine("[IOHID] Virtual Home Button pressed (750x1334)")
            lastTouchSummary = "Đã gửi nút Home ảo iOS 11"
            updateHudText()
        }

        binding.btnCloseDisplay.setOnClickListener {
            finish()
        }
    }

    override fun surfaceCreated(holder: SurfaceHolder) {
        surfaceReady = true
        fpsWindowStartNs = System.nanoTime()
        frameCounter = 0
        Choreographer.getInstance().postFrameCallback(this)
    }

    override fun surfaceChanged(holder: SurfaceHolder, format: Int, width: Int, height: Int) {
        surfaceWidth = width
        surfaceHeight = height
        if (width > 0 && height > 0) {
            NativeVmBridge.nativeRenderCalibrationSurface(holder.surface, width, height, 0)
        }
    }

    override fun surfaceDestroyed(holder: SurfaceHolder) {
        surfaceReady = false
        Choreographer.getInstance().removeFrameCallback(this)
    }

    override fun doFrame(frameTimeNanos: Long) {
        if (!surfaceReady) return

        frameCounter++
        if (fpsWindowStartNs == 0L) {
            fpsWindowStartNs = frameTimeNanos
        }
        val elapsedNs = frameTimeNanos - fpsWindowStartNs
        if (elapsedNs >= 1_000_000_000L) {
            measuredFps = ((frameCounter * 1_000_000_000L) / elapsedNs).toInt()
            frameCounter = 0
            fpsWindowStartNs = frameTimeNanos
            updateHudText()
        }

        Choreographer.getInstance().postFrameCallback(this)
    }

    private fun updateHudText() {
        val telemetry = HostTelemetryReader.read(this)
        binding.tvDisplayHud.text = String.format(
            Locale.US,
            "750×1334 @2x · %d FPS · %d MiB\n%s",
            measuredFps,
            telemetry.appUsedRamMiB,
            lastTouchSummary
        )
    }

    override fun onPause() {
        super.onPause()
        Choreographer.getInstance().removeFrameCallback(this)
    }
}
