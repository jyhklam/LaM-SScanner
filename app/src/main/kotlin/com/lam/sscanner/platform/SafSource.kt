package com.lam.sscanner.platform

import android.content.Context
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import com.lam.sscanner.engine.io.ByteArraySource
import com.lam.sscanner.engine.io.FileChannelSource
import com.lam.sscanner.engine.io.RandomAccessSource
import java.io.FileInputStream
import java.io.IOException

/** Opens a content:// URI read-only as a seekable source. Untrusted bytes are never copied to disk. */
object SafSource {
    const val IN_MEMORY_CAP = 48 shl 20

    class Opened(val source: RandomAccessSource, private val pfd: ParcelFileDescriptor?) : AutoCloseable {
        override fun close() { runCatching { source.close() }; runCatching { pfd?.close() } }
    }

    fun open(ctx: Context, uri: Uri): Opened {
        val pfd = ctx.contentResolver.openFileDescriptor(uri, "r") ?: throw IOException("The file could not be opened")
        try {
            if (pfd.statSize > 0) {
                val ch = FileInputStream(pfd.fileDescriptor).channel
                ch.position(0)
                return Opened(FileChannelSource(ch), pfd)
            }
        } catch (e: IOException) {
            // not seekable (e.g. a pipe) — fall through to a bounded in-memory read
        }
        pfd.close()
        val bytes = ctx.contentResolver.openInputStream(uri)?.use { s ->
            val out = java.io.ByteArrayOutputStream()
            val buf = ByteArray(65536)
            while (true) {
                val n = s.read(buf); if (n < 0) break
                out.write(buf, 0, n)
                if (out.size() > IN_MEMORY_CAP) throw IOException("This file can't be read randomly and is larger than 48 MB")
            }
            out.toByteArray()
        } ?: throw IOException("The file could not be opened")
        return Opened(ByteArraySource(bytes), null)
    }

    fun displayName(ctx: Context, uri: Uri): String {
        runCatching {
            ctx.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                if (c.moveToFirst()) c.getString(0)?.let { return it }
            }
        }
        return uri.lastPathSegment?.substringAfterLast('/') ?: "file"
    }

    fun canDelete(ctx: Context, uri: Uri): Boolean = runCatching {
        if (!DocumentsContract.isDocumentUri(ctx, uri)) return false
        ctx.contentResolver.query(uri, arrayOf(DocumentsContract.Document.COLUMN_FLAGS), null, null, null)?.use { c ->
            c.moveToFirst() && (c.getInt(0) and DocumentsContract.Document.FLAG_SUPPORTS_DELETE) != 0
        } ?: false
    }.getOrDefault(false)

    fun delete(ctx: Context, uri: Uri): Boolean = runCatching { DocumentsContract.deleteDocument(ctx.contentResolver, uri) }.getOrDefault(false)
}
