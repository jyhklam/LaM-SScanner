package com.lam.sscanner.engine.bundle

import com.lam.sscanner.engine.io.ByteArraySource
import com.lam.sscanner.engine.io.RandomAccessSource
import com.lam.sscanner.engine.zip.EntryStreamer
import com.lam.sscanner.engine.zip.ZipInspection

data class SplitRef(val name: String, val source: RandomAccessSource?, val skippedReason: String?)

/** Finds the APKs inside .xapk/.apks/.apkm bundles without writing anything to disk. */
object BundleReader {
    /**
     * STORED splits are zero-copy views. Compressed splits are inflated into memory, each up to [maxInMemory]
     * and all together up to [maxTotalInMemory]; anything beyond is skipped with a reason (coverage, never a crash).
     */
    fun splits(
        src: RandomAccessSource, zip: ZipInspection, streamer: EntryStreamer,
        maxInMemory: Int = 48 shl 20, maxTotalInMemory: Long = 96L shl 20,
    ): List<SplitRef> {
        val apks = zip.entries.filter { it.name.lowercase().endsWith(".apk") }
        val ordered = apks.sortedBy { if (isBase(it.name)) 0 else 1 }
        var used = 0L
        return ordered.map { e ->
            when {
                e.method != 8 -> SplitRef(e.name, streamer.storedSlice(e), null)
                e.uncompressedSize > maxInMemory -> SplitRef(e.name, null, "${e.name} is compressed and larger than ${maxInMemory shr 20} MB, so it was not opened")
                used + e.uncompressedSize > maxTotalInMemory -> SplitRef(e.name, null, "${e.name} was not opened: the bundle's compressed splits exceed the ${maxTotalInMemory shr 20} MB memory limit")
                else -> try {
                    val bytes = ByteArray(e.uncompressedSize.toInt())
                    streamer.open(e, e.uncompressedSize).use { s ->
                        var off = 0
                        while (off < bytes.size) { val n = s.read(bytes, off, bytes.size - off); if (n < 0) break; off += n }
                        if (off != bytes.size) throw java.io.IOException("ended early ($off of ${bytes.size} bytes)")
                    }
                    used += e.uncompressedSize
                    SplitRef(e.name, ByteArraySource(bytes), null)
                } catch (ex: Exception) {
                    SplitRef(e.name, null, "${e.name} could not be read (${ex.message})")
                }
            }
        }
    }

    fun isBase(name: String): Boolean {
        val n = name.substringAfterLast('/').lowercase()
        return n == "base.apk" || (n.endsWith(".apk") && !n.startsWith("split_") && !n.startsWith("config.") && "config." !in n)
    }
}
