package com.iosvm.u11plus

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import org.apache.commons.compress.archivers.sevenz.SevenZArchiveEntry
import org.apache.commons.compress.archivers.sevenz.SevenZFile
import java.io.BufferedInputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStreamReader
import java.nio.file.Files
import java.util.Locale
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream

data class ArchiveImportResult(
    val ok: Boolean,
    val extractedFiles: Int,
    val totalBytesWritten: Long,
    val detectedFormat: String,
    val summaryVi: String
)

internal data class ParsedPartDescriptor(
    val groupKey: String,
    val partNumber: Int?,
    val originalName: String
)

object SandboxArchiveImporter {
    private val SPLIT_PART_REGEX = Regex("""^(.+?)\.(?:part_?(\d+)|(\d{3,}))$""", RegexOption.IGNORE_CASE)
    private val PROGRESS_PCT_REGEX = Regex("""\b(\d{1,3})%""")
    private val SEVEN_Z_MAGIC = byteArrayOf(0x37, 0x7A, 0xBC.toByte(), 0xAF.toByte(), 0x27, 0x1C)
    private const val STREAM_BUFFER_BYTES = 1024 * 1024 // 1 MiB streaming buffer (low RAM usage)

    internal fun parsePartName(fileName: String): ParsedPartDescriptor {
        val cleanName = fileName.trim().ifEmpty { "archive_part" }
        val match = SPLIT_PART_REGEX.matchEntire(cleanName)
        if (match != null) {
            val base = match.groupValues[1]
            val numStr = match.groupValues[2].ifEmpty { match.groupValues[3] }
            val partNum = numStr.toIntOrNull()
            return ParsedPartDescriptor(
                groupKey = base.lowercase(Locale.US),
                partNumber = partNum,
                originalName = cleanName
            )
        }
        return ParsedPartDescriptor(
            groupKey = cleanName.lowercase(Locale.US),
            partNumber = null,
            originalName = cleanName
        )
    }

    internal fun normalizeSandboxRelativePath(rawEntryName: String): String? {
        var rel = rawEntryName.replace('\\', '/').trim()
        while (rel.startsWith("/")) {
            rel = rel.substring(1)
        }
        if (rel.startsWith("ios11_sandbox/")) {
            rel = rel.removePrefix("ios11_sandbox/")
        }
        if (rel.isEmpty() || rel == ".") return null
        val segments = rel.split('/')
        for (seg in segments) {
            if (seg == ".." || seg.contains('\u0000')) {
                throw SecurityException("Phát hiện đường dẫn thoát Sandbox không hợp lệ: $rawEntryName")
            }
        }
        return segments.filter { it.isNotEmpty() && it != "." }.joinToString("/")
    }

    private data class PickedUriItem(
        val uri: Uri,
        val displayName: String,
        val sizeBytes: Long,
        val parsed: ParsedPartDescriptor
    )

    fun importUrisIntoSandbox(
        context: Context,
        uris: List<Uri>,
        sandboxRoot: File,
        onProgress: (percent: Int, statusVi: String) -> Unit
    ): ArchiveImportResult {
        if (uris.isEmpty()) {
            return ArchiveImportResult(
                ok = false,
                extractedFiles = 0,
                totalBytesWritten = 0L,
                detectedFormat = "none",
                summaryVi = "Chưa chọn tệp nào để nhập."
            )
        }

        sandboxRoot.mkdirs()
        val canonicalRoot = sandboxRoot.canonicalFile
        val tmpDir = File(sandboxRoot, "_import_tmp").apply {
            deleteRecursively()
            mkdirs()
        }

        var totalFiles = 0
        var totalBytes = 0L
        val formatsUsed = linkedSetOf<String>()

        try {
            val resolver = context.contentResolver
            val items = uris.mapIndexed { idx, uri ->
                val (name, size) = queryDisplayNameAndSize(context, uri, "picked_$idx")
                PickedUriItem(
                    uri = uri,
                    displayName = name,
                    sizeBytes = size,
                    parsed = parsePartName(name)
                )
            }

            // Group split volumes (.7z.part01 + .7z.part02, .part00 + .part01, .7z.001 + .7z.002)
            val grouped = linkedMapOf<String, MutableList<PickedUriItem>>()
            for (item in items) {
                grouped.getOrPut(item.parsed.groupKey) { mutableListOf() }.add(item)
            }

            val groupEntries = grouped.values.toList()
            for ((gIdx, rawGroup) in groupEntries.withIndex()) {
                val sortedGroup = rawGroup.sortedWith(
                    compareBy<PickedUriItem> { it.parsed.partNumber ?: Int.MAX_VALUE }
                        .thenBy { it.displayName.lowercase(Locale.US) }
                )
                val first = sortedGroup.first()
                val isSplitGroup = sortedGroup.size > 1 || first.parsed.partNumber != null
                val lowerGroupKey = first.parsed.groupKey

                // Fast-path: single standalone .zip streams straight from ContentResolver without temp disk copy
                if (!isSplitGroup && lowerGroupKey.endsWith(".zip")) {
                    formatsUsed.add("zip")
                    onProgress(15, "Đang giải nén ZIP: ${first.displayName}...")
                    resolver.openInputStream(first.uri)?.use { rawIn ->
                        val (cnt, bytes) = extractZipStream(
                            zipIn = ZipInputStream(BufferedInputStream(rawIn, STREAM_BUFFER_BYTES)),
                            canonicalRoot = canonicalRoot,
                            onEntry = { rel ->
                                onProgress(65, "Đang giải nén ZIP: $rel")
                            }
                        )
                        totalFiles += cnt
                        totalBytes += bytes
                    } ?: error("Không mở được luồng đọc tệp ${first.displayName}")
                    continue
                }

                // Fast-path: single uncompressed known firmware/rootfs file (not .7z / .zip / .part)
                if (!isSplitGroup && !lowerGroupKey.endsWith(".7z")) {
                    val destFile = resolveDirectSandboxTarget(canonicalRoot, first.displayName)
                    if (destFile != null) {
                        formatsUsed.add("raw-file")
                        destFile.parentFile?.mkdirs()
                        onProgress(25, "Đang chép ${first.displayName} vào Sandbox...")
                        var copied = 0L
                        val buf = ByteArray(STREAM_BUFFER_BYTES)
                        resolver.openInputStream(first.uri)?.use { src ->
                            FileOutputStream(destFile).use { dst ->
                                while (true) {
                                    val r = src.read(buf)
                                    if (r <= 0) break
                                    dst.write(buf, 0, r)
                                    copied += r
                                }
                            }
                        } ?: error("Không thể đọc ${first.displayName}")
                        totalFiles += 1
                        totalBytes += copied
                        continue
                    }
                }

                // Multi-part (.7z.part*, .part*, .7z.001*) or single .7z -> stream parts sequentially to disk
                val firstPartNum = first.parsed.partNumber
                if (isSplitGroup && firstPartNum != null && firstPartNum > 1) {
                    return ArchiveImportResult(
                        ok = false,
                        extractedFiles = 0,
                        totalBytesWritten = 0L,
                        detectedFormat = "incomplete-parts",
                        summaryVi = "Thiếu phần đầu (.part01 / .part0)! Hãy chọn TẤT CẢ các tệp chia nhỏ (từ phần 1 trở đi) cùng lúc."
                    )
                }

                val assembledFile = File(tmpDir, "assembled_group_$gIdx.bin")
                val expectedBytes = sortedGroup.sumOf { maxOf(0L, it.sizeBytes) }
                var assembledBytes = 0L
                val buf = ByteArray(STREAM_BUFFER_BYTES)

                FileOutputStream(assembledFile).use { out ->
                    sortedGroup.forEachIndexed { partIdx, part ->
                        onProgress(
                            ((partIdx.toFloat() / sortedGroup.size.coerceAtLeast(1)) * 40f).toInt().coerceIn(5, 45),
                            "Đang ghép phần ${partIdx + 1}/${sortedGroup.size}: ${part.displayName}"
                        )
                        resolver.openInputStream(part.uri)?.use { src ->
                            while (true) {
                                val n = src.read(buf)
                                if (n <= 0) break
                                out.write(buf, 0, n)
                                assembledBytes += n
                                if (expectedBytes > 0) {
                                    val pct = ((assembledBytes * 45L) / expectedBytes).toInt().coerceIn(1, 45)
                                    onProgress(pct, "Đang ghép ${part.displayName} (${assembledBytes / (1024 * 1024)} MiB)...")
                                }
                            }
                        } ?: error("Không mở được phần tệp ${part.displayName}")
                    }
                }

                // Inspect magic bytes of assembled stream to choose real extractor
                val magic = readHeaderMagic(assembledFile)
                when {
                    isSevenZipMagic(magic) -> {
                        formatsUsed.add(if (isSplitGroup) "7z.part" else "7z")
                        val (cnt, bytes) = extractSevenZipFile(
                            context = context,
                            sevenZSource = assembledFile,
                            tmpStageParent = tmpDir,
                            stageIndex = gIdx,
                            canonicalRoot = canonicalRoot,
                            onProgress = onProgress
                        )
                        totalFiles += cnt
                        totalBytes += bytes
                    }
                    isZipMagic(magic) -> {
                        formatsUsed.add(if (isSplitGroup) "zip.part" else "zip")
                        FileInputStream(assembledFile).use { fin ->
                            val (cnt, bytes) = extractZipStream(
                                zipIn = ZipInputStream(BufferedInputStream(fin, STREAM_BUFFER_BYTES)),
                                canonicalRoot = canonicalRoot,
                                onEntry = { rel ->
                                    onProgress(70, "Đang giải nén ZIP: $rel")
                                }
                            )
                            totalFiles += cnt
                            totalBytes += bytes
                        }
                    }
                    lowerGroupKey.contains("rootfs") || lowerGroupKey.endsWith(".img") -> {
                        formatsUsed.add("rootfs.part")
                        onProgress(80, "Đang hoàn tất tệp ios11_rootfs.img...")
                        val destRootfs = File(canonicalRoot, "ios11_rootfs.img")
                        if (destRootfs.exists()) destRootfs.delete()
                        if (!assembledFile.renameTo(destRootfs)) {
                            assembledFile.copyTo(destRootfs, overwrite = true)
                            assembledFile.delete()
                        }
                        totalFiles += 1
                        totalBytes += destRootfs.length()
                    }
                    else -> {
                        return ArchiveImportResult(
                            ok = false,
                            extractedFiles = 0,
                            totalBytesWritten = 0L,
                            detectedFormat = "unknown",
                            summaryVi = "Không nhận dạng được định dạng tệp ghép (${first.displayName}). Hãy đảm bảo đã chọn đủ toàn bộ các phần .7z.part01, .7z.part02..."
                        )
                    }
                }
                assembledFile.delete()
            }

            // If user extracted nested .part00 / .part01 RootFS chunks from .zip files, auto-merge them
            val mergedRootfsBytes = autoMergeRootfsPartsIfPresent(canonicalRoot, onProgress)
            if (mergedRootfsBytes > 0L) {
                formatsUsed.add("auto-merged-rootfs")
                totalBytes = maxOf(totalBytes, mergedRootfsBytes)
            }

            onProgress(100, "Hoàn tất nhập dữ liệu Sandbox!")
            val fmtLabel = formatsUsed.joinToString("+").ifEmpty { "archive" }
            val writtenMiB = totalBytes / (1024L * 1024L)
            return ArchiveImportResult(
                ok = totalFiles > 0,
                extractedFiles = totalFiles,
                totalBytesWritten = totalBytes,
                detectedFormat = fmtLabel,
                summaryVi = "Đã nhập & giải nén thành công $totalFiles tệp ($writtenMiB MiB · $fmtLabel) vào ios11_sandbox/."
            )
        } catch (t: Throwable) {
            return ArchiveImportResult(
                ok = false,
                extractedFiles = totalFiles,
                totalBytesWritten = totalBytes,
                detectedFormat = formatsUsed.joinToString("+").ifEmpty { "error" },
                summaryVi = "Lỗi nhập gói dữ liệu: ${t.message ?: t.javaClass.simpleName}"
            )
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    private fun extractSevenZipFile(
        context: Context,
        sevenZSource: File,
        tmpStageParent: File,
        stageIndex: Int,
        canonicalRoot: File,
        onProgress: (percent: Int, statusVi: String) -> Unit
    ): Pair<Int, Long> {
        val nativeLibDir = context.applicationInfo.nativeLibraryDir
        val sevenZExec = File(nativeLibDir, "lib7zz_exec.so")
        if (sevenZExec.exists() && sevenZExec.canExecute()) {
            return extractSevenZipNative7zz(
                sevenZExec = sevenZExec,
                nativeLibDir = nativeLibDir,
                sevenZSource = sevenZSource,
                tmpStageParent = tmpStageParent,
                stageIndex = stageIndex,
                canonicalRoot = canonicalRoot,
                onProgress = onProgress
            )
        }

        return extractSevenZipCommonsFallback(
            sevenZSource = sevenZSource,
            canonicalRoot = canonicalRoot,
            onProgress = onProgress
        )
    }

    private fun extractSevenZipNative7zz(
        sevenZExec: File,
        nativeLibDir: String,
        sevenZSource: File,
        tmpStageParent: File,
        stageIndex: Int,
        canonicalRoot: File,
        onProgress: (percent: Int, statusVi: String) -> Unit
    ): Pair<Int, Long> {
        val stageDir = File(tmpStageParent, "extracted_7z_$stageIndex").apply {
            deleteRecursively()
            mkdirs()
        }

        onProgress(46, "Đang giải nén 7z Native (hỗ trợ LZMA2 + ARM64 BCJ [10])...")
        val pb = ProcessBuilder(
            sevenZExec.absolutePath,
            "x",
            "-t7z",
            "-y",
            "-mmt=2",
            "-bb1",
            "-bsp1",
            "-o${stageDir.absolutePath}",
            sevenZSource.absolutePath
        )
        pb.redirectErrorStream(true)
        pb.environment()["LD_LIBRARY_PATH"] = nativeLibDir

        val proc = pb.start()
        val recentLines = ArrayDeque<String>(16)
        var lastReportedPct = 46

        InputStreamReader(proc.inputStream, Charsets.UTF_8).use { reader ->
            val tokenBuf = StringBuilder()
            val charArr = CharArray(512)
            while (true) {
                val n = reader.read(charArr)
                if (n < 0) break
                for (i in 0 until n) {
                    val ch = charArr[i]
                    if (ch == '\r' || ch == '\n') {
                        val line = tokenBuf.toString().trim()
                        tokenBuf.setLength(0)
                        if (line.isNotEmpty()) {
                            if (recentLines.size >= 14) recentLines.removeFirst()
                            recentLines.addLast(line)
                            val pctMatch = PROGRESS_PCT_REGEX.find(line)
                            if (pctMatch != null) {
                                val rawPct = (pctMatch.groupValues[1].toIntOrNull() ?: 0).coerceIn(0, 100)
                                val mapped = (46 + (rawPct * 48) / 100).coerceIn(46, 94)
                                if (mapped > lastReportedPct) {
                                    lastReportedPct = mapped
                                    val detail = line.substringAfter('-', "").trim().ifEmpty { "đang xả dữ liệu" }
                                    onProgress(mapped, "Đang giải nén 7z ($rawPct%): $detail")
                                }
                            } else if (line.startsWith("- ")) {
                                val entryName = line.removePrefix("- ").trim()
                                onProgress(lastReportedPct, "Đang giải nén 7z: $entryName")
                            }
                        }
                    } else {
                        if (tokenBuf.length < 320) tokenBuf.append(ch)
                    }
                }
            }
            val leftover = tokenBuf.toString().trim()
            if (leftover.isNotEmpty()) {
                if (recentLines.size >= 14) recentLines.removeFirst()
                recentLines.addLast(leftover)
            }
        }

        val exitCode = proc.waitFor()
        if (exitCode != 0) {
            val diag = recentLines.takeLast(4).joinToString(" | ")
            error("7zz giải nén thất bại (mã $exitCode): $diag")
        }

        onProgress(95, "Đang kiểm tra bảo mật Sandbox & chuyển tệp vào ios11_sandbox/...")
        var count = 0
        var writtenTotal = 0L
        val stageCanonical = stageDir.canonicalFile

        stageDir.walkTopDown().forEach { item ->
            if (item == stageDir) return@forEach
            if (Files.isSymbolicLink(item.toPath())) {
                throw SecurityException("Chặn symbolic link trong gói .7z: ${item.name}")
            }
            val relFromStage = item.canonicalFile.relativeTo(stageCanonical).path
            val normalizedRel = normalizeSandboxRelativePath(relFromStage) ?: return@forEach
            val dest = File(canonicalRoot, normalizedRel).canonicalFile
            if (!dest.path.startsWith(canonicalRoot.path + File.separator) && dest != canonicalRoot) {
                throw SecurityException("Chặn ghi ngoài Sandbox: $relFromStage")
            }
            if (item.isDirectory) {
                dest.mkdirs()
            } else {
                dest.parentFile?.mkdirs()
                if (dest.exists()) dest.delete()
                val fileBytes = item.length()
                if (!item.renameTo(dest)) {
                    item.copyTo(dest, overwrite = true)
                    item.delete()
                }
                count++
                writtenTotal += fileBytes
            }
        }

        stageDir.deleteRecursively()
        return count to writtenTotal
    }

    private fun extractSevenZipCommonsFallback(
        sevenZSource: File,
        canonicalRoot: File,
        onProgress: (percent: Int, statusVi: String) -> Unit
    ): Pair<Int, Long> {
        var count = 0
        var writtenTotal = 0L
        var estimatedUncompressed = 0L

        try {
            // Compute total uncompressed size for smooth percentage telemetry
            SevenZFile.builder().setFile(sevenZSource).get().use { szScan ->
                var e: SevenZArchiveEntry? = szScan.nextEntry
                while (e != null) {
                    if (!e.isDirectory && e.size > 0L) {
                        estimatedUncompressed += e.size
                    }
                    e = szScan.nextEntry
                }
            }

            val buf = ByteArray(256 * 1024)
            SevenZFile.builder().setFile(sevenZSource).get().use { sz ->
                var entry: SevenZArchiveEntry? = sz.nextEntry
                while (entry != null) {
                    val rel = normalizeSandboxRelativePath(entry.name)
                    if (rel != null) {
                        val dest = File(canonicalRoot, rel).canonicalFile
                        if (!dest.path.startsWith(canonicalRoot.path + File.separator) && dest != canonicalRoot) {
                            throw SecurityException("Chặn ghi ngoài Sandbox: ${entry.name}")
                        }
                        if (entry.isDirectory) {
                            dest.mkdirs()
                        } else {
                            dest.parentFile?.mkdirs()
                            FileOutputStream(dest).use { out ->
                                while (true) {
                                    val read = sz.read(buf, 0, buf.size)
                                    if (read <= 0) break
                                    out.write(buf, 0, read)
                                    writtenTotal += read
                                    val pct = if (estimatedUncompressed > 0L) {
                                        (45 + ((writtenTotal * 52L) / estimatedUncompressed)).toInt().coerceIn(45, 97)
                                    } else {
                                        75
                                    }
                                    onProgress(pct, "Đang giải nén 7z: $rel (${writtenTotal / (1024 * 1024)} MiB)")
                                }
                            }
                            count++
                        }
                    }
                    entry = sz.nextEntry
                }
            }
        } catch (t: Throwable) {
            val msg = t.message.orEmpty()
            if (msg.contains("Unsupported compression method [10]", ignoreCase = true)) {
                error("Gói .7z dùng bộ lọc ARM64 BCJ [10] và APK thiếu lib7zz_exec.so. Hãy cập nhật bản APK mới nhất hoặc giải nén bằng 7-Zip/ZArchiver.")
            }
            throw t
        }
        return count to writtenTotal
    }

    private fun extractZipStream(
        zipIn: ZipInputStream,
        canonicalRoot: File,
        onEntry: (String) -> Unit
    ): Pair<Int, Long> {
        var count = 0
        var writtenTotal = 0L
        val buf = ByteArray(STREAM_BUFFER_BYTES)
        var entry: ZipEntry? = zipIn.nextEntry
        while (entry != null) {
            val rel = normalizeSandboxRelativePath(entry.name)
            if (rel != null) {
                val dest = File(canonicalRoot, rel).canonicalFile
                if (!dest.path.startsWith(canonicalRoot.path + File.separator) && dest != canonicalRoot) {
                    throw SecurityException("Chặn giải nén ZIP ngoài Sandbox: ${entry.name}")
                }
                if (entry.isDirectory) {
                    dest.mkdirs()
                } else {
                    dest.parentFile?.mkdirs()
                    onEntry(rel)
                    FileOutputStream(dest).use { out ->
                        while (true) {
                            val r = zipIn.read(buf)
                            if (r <= 0) break
                            out.write(buf, 0, r)
                            writtenTotal += r
                        }
                    }
                    count++
                }
            }
            zipIn.closeEntry()
            entry = zipIn.nextEntry
        }
        return count to writtenTotal
    }

    private fun autoMergeRootfsPartsIfPresent(
        canonicalRoot: File,
        onProgress: (percent: Int, statusVi: String) -> Unit
    ): Long {
        val partFiles = canonicalRoot.listFiles { file ->
            file.isFile && file.name.startsWith("ios11_rootfs.img.part", ignoreCase = true)
        }?.sortedWith(
            compareBy<File> {
                it.name.substringAfterLast("part", "").toIntOrNull() ?: Int.MAX_VALUE
            }.thenBy { it.name }
        ).orEmpty()

        if (partFiles.isEmpty()) return 0L

        onProgress(92, "Đang tự động ghép ${partFiles.size} mảnh ios11_rootfs.img.part*...")
        val outImg = File(canonicalRoot, "ios11_rootfs.img")
        val buf = ByteArray(STREAM_BUFFER_BYTES)
        var total = 0L
        FileOutputStream(outImg).use { out ->
            for (pf in partFiles) {
                FileInputStream(pf).use { src ->
                    while (true) {
                        val n = src.read(buf)
                        if (n <= 0) break
                        out.write(buf, 0, n)
                        total += n
                    }
                }
                pf.delete()
            }
        }
        return total
    }

    private fun resolveDirectSandboxTarget(canonicalRoot: File, fileName: String): File? {
        val lower = fileName.lowercase(Locale.US)
        return when {
            lower == "kernelcache.raw" ||
                lower == "kernelcache.d10ap.im4p.payload" ||
                lower == "devicetree.raw" ||
                lower == "devicetree.d10ap.raw" ||
                lower == "ramdisk.d10ap.raw" -> File(canonicalRoot, "firmware/$fileName")
            lower == "ios11_rootfs.img" || lower == "sandbox_manifest.json" -> File(canonicalRoot, fileName)
            else -> null
        }
    }

    private fun readHeaderMagic(file: File): ByteArray {
        val head = ByteArray(8)
        val n = FileInputStream(file).use { it.read(head) }
        return if (n <= 0) ByteArray(0) else head.copyOf(n)
    }

    private fun isSevenZipMagic(magic: ByteArray): Boolean {
        if (magic.size < SEVEN_Z_MAGIC.size) return false
        for (i in SEVEN_Z_MAGIC.indices) {
            if (magic[i] != SEVEN_Z_MAGIC[i]) return false
        }
        return true
    }

    private fun isZipMagic(magic: ByteArray): Boolean {
        if (magic.size < 4) return false
        return magic[0] == 0x50.toByte() && magic[1] == 0x4B.toByte() &&
            ((magic[2] == 0x03.toByte() && magic[3] == 0x04.toByte()) ||
                (magic[2] == 0x05.toByte() && magic[3] == 0x06.toByte()))
    }

    private fun queryDisplayNameAndSize(context: Context, uri: Uri, fallbackName: String): Pair<String, Long> {
        var name = uri.lastPathSegment?.substringAfterLast('/') ?: fallbackName
        var size = -1L
        try {
            context.contentResolver.query(uri, null, null, null, null)?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (nameIdx >= 0) {
                        val candidate = cursor.getString(nameIdx)
                        if (!candidate.isNullOrBlank()) name = candidate
                    }
                    val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
                    if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) {
                        size = cursor.getLong(sizeIdx)
                    }
                }
            }
        } catch (_: Throwable) {
            // Fall back to URI last path segment
        }
        return name to size
    }
}
