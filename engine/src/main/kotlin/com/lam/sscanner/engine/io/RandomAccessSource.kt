package com.lam.sscanner.engine.io

import java.io.Closeable
import java.io.IOException

/** Read-only random access over untrusted bytes. Implementations never write to disk. */
interface RandomAccessSource : Closeable {
    val size: Long

    /** Reads up to [length] bytes at [position]; returns bytes read or -1 at EOF. */
    fun read(position: Long, dst: ByteArray, offset: Int, length: Int): Int

    override fun close() {}
}

class TruncatedException(msg: String) : IOException(msg)

fun RandomAccessSource.readFully(position: Long, length: Int): ByteArray {
    if (position < 0 || length < 0 || position + length > size) {
        throw TruncatedException("read $length bytes at $position exceeds size $size")
    }
    val out = ByteArray(length)
    var done = 0
    while (done < length) {
        val n = read(position + done, out, done, length - done)
        if (n <= 0) throw TruncatedException("unexpected end at ${position + done}")
        done += n
    }
    return out
}

fun RandomAccessSource.u8(pos: Long): Int = readFully(pos, 1)[0].toInt() and 0xff

fun RandomAccessSource.u16(pos: Long): Int {
    val b = readFully(pos, 2)
    return (b[0].toInt() and 0xff) or ((b[1].toInt() and 0xff) shl 8)
}

fun RandomAccessSource.u32(pos: Long): Long {
    val b = readFully(pos, 4)
    return le(b, 0, 4)
}

fun RandomAccessSource.u64(pos: Long): Long = le(readFully(pos, 8), 0, 8)

internal fun le(b: ByteArray, off: Int, len: Int): Long {
    var v = 0L
    for (i in len - 1 downTo 0) v = (v shl 8) or (b[off + i].toLong() and 0xff)
    return v
}
