package com.iosvm.u11plus

import android.os.SystemClock
import android.util.SparseLongArray
import android.view.MotionEvent

data class GuestTouchSample(
    val pointerId: Int,
    val guestX: Float,
    val guestY: Float,
    val forceNormalized: Float,
    val insideViewport: Boolean,
    val threeDTouchTriggered: Boolean
)

class TouchMapper {
    private val pointerDownElapsedMs = SparseLongArray()

    fun processMotionEvent(
        event: MotionEvent,
        surfaceWidth: Int,
        surfaceHeight: Int,
        bottomReservedPx: Int = 0
    ): List<GuestTouchSample> {
        val actionMasked = event.actionMasked
        val actionIdx = event.actionIndex
        val now = SystemClock.uptimeMillis()

        when (actionMasked) {
            MotionEvent.ACTION_DOWN, MotionEvent.ACTION_POINTER_DOWN -> {
                val pid = event.getPointerId(actionIdx)
                pointerDownElapsedMs.put(pid, now)
            }
            MotionEvent.ACTION_CANCEL -> {
                pointerDownElapsedMs.clear()
                return emptyList()
            }
        }

        val count = minOf(event.pointerCount, MAX_POINTERS)
        val samples = ArrayList<GuestTouchSample>(count)
        for (i in 0 until count) {
            val pid = event.getPointerId(i)
            val downTime = pointerDownElapsedMs.get(pid, now)
            val holdMs = maxOf(0L, now - downTime)

            val mapped = NativeVmBridge.nativeMapTouchToGuest(
                pointerId = pid,
                rawX = event.getX(i),
                rawY = event.getY(i),
                touchSize = event.getSize(i),
                holdDurationMs = holdMs,
                surfaceWidth = surfaceWidth,
                surfaceHeight = surfaceHeight,
                bottomReservedPx = bottomReservedPx
            )

            if (mapped.size >= 5) {
                samples.add(
                    GuestTouchSample(
                        pointerId = pid,
                        guestX = mapped[0],
                        guestY = mapped[1],
                        forceNormalized = mapped[2],
                        insideViewport = mapped[3] > 0.5f,
                        threeDTouchTriggered = mapped[4] > 0.5f
                    )
                )
            }
        }

        if (actionMasked == MotionEvent.ACTION_UP || actionMasked == MotionEvent.ACTION_POINTER_UP) {
            val pid = event.getPointerId(actionIdx)
            pointerDownElapsedMs.delete(pid)
        }

        return samples
    }

    companion object {
        private const val MAX_POINTERS = 5
    }
}
