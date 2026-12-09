package com.iosvm.u11plus

import android.graphics.Bitmap
import java.io.BufferedOutputStream
import java.io.File
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

object SandboxExportHelper {
    fun exportLogsZip(sandboxRoot: File): File {
        val exportsDir = File(sandboxRoot, "exports").apply { mkdirs() }
        val stamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
        val zipFile = File(exportsDir, "ios11_vm_logs_$stamp.zip")

        val candidates = listOf(
            "logs/uart_kernel.log" to File(sandboxRoot, "logs/uart_kernel.log"),
            "logs/metal2gles.log" to File(sandboxRoot, "logs/metal2gles.log"),
            "sandbox_manifest.json" to File(sandboxRoot, "sandbox_manifest.json"),
            "clipboard/pasteboard.txt" to File(sandboxRoot, "clipboard/pasteboard.txt")
        )

        ZipOutputStream(BufferedOutputStream(FileOutputStream(zipFile))).use { zos ->
            var entryCount = 0
            for ((entryName, srcFile) in candidates) {
                if (srcFile.exists() && srcFile.isFile) {
                    zos.putNextEntry(ZipEntry(entryName))
                    srcFile.inputStream().use { input ->
                        input.copyTo(zos)
                    }
                    zos.closeEntry()
                    entryCount++
                }
            }
            if (entryCount == 0) {
                zos.putNextEntry(ZipEntry("logs/summary.txt"))
                zos.write("iOS 11.4.1 D10AP Userspace VM - No log files written yet.\n".toByteArray())
                zos.closeEntry()
            }
        }
        return zipFile
    }

    fun saveGuestScreenshotPng(
        sandboxRoot: File,
        rgbaBytes: ByteArray,
        width: Int = 750,
        height: Int = 1334
    ): File {
        val shotsDir = File(sandboxRoot, "screenshots").apply { mkdirs() }
        val stamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
        val pngFile = File(shotsDir, "ios11_shot_$stamp.png")

        val expected = width * height * 4
        require(rgbaBytes.size >= expected) {
            "Guest framebuffer buffer smaller than ${width}x${height} RGBA_8888"
        }

        val bitmap = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888)
        bitmap.copyPixelsFromBuffer(ByteBuffer.wrap(rgbaBytes, 0, expected))
        FileOutputStream(pngFile).use { fos ->
            bitmap.compress(Bitmap.CompressFormat.PNG, 100, fos)
        }
        bitmap.recycle()
        return pngFile
    }
}
