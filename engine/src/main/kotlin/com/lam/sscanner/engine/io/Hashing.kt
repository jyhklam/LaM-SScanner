package com.lam.sscanner.engine.io

import java.io.InputStream
import java.security.MessageDigest

object Hashing {
    const val BUFFER = 65536

    fun sha256Hex(src: RandomAccessSource): String {
        val md = MessageDigest.getInstance("SHA-256")
        val buf = ByteArray(BUFFER)
        var pos = 0L
        while (pos < src.size) {
            val n = src.read(pos, buf, 0, minOf(BUFFER.toLong(), src.size - pos).toInt())
            if (n <= 0) throw TruncatedException("short read while hashing at $pos")
            md.update(buf, 0, n)
            pos += n
        }
        return hex(md.digest())
    }

    fun sha256Hex(stream: InputStream): String {
        val md = MessageDigest.getInstance("SHA-256")
        val buf = ByteArray(BUFFER)
        while (true) {
            val n = stream.read(buf)
            if (n < 0) break
            md.update(buf, 0, n)
        }
        return hex(md.digest())
    }

    fun sha256Hex(bytes: ByteArray): String = hex(MessageDigest.getInstance("SHA-256").digest(bytes))

    fun hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it.toInt() and 0xff) }
}
