package com.lam.sscanner.engine.io

import java.nio.ByteBuffer
import java.nio.channels.FileChannel

class ByteArraySource(private val bytes: ByteArray) : RandomAccessSource {
    override val size: Long get() = bytes.size.toLong()
    override fun read(position: Long, dst: ByteArray, offset: Int, length: Int): Int {
        if (position >= bytes.size) return -1
        val n = minOf(length.toLong(), bytes.size - position).toInt()
        System.arraycopy(bytes, position.toInt(), dst, offset, n)
        return n
    }
}

/** Positional reads over a file descriptor's channel (SAF ParcelFileDescriptor or installed APK path). */
class FileChannelSource(private val channel: FileChannel) : RandomAccessSource {
    override val size: Long = channel.size()
    override fun read(position: Long, dst: ByteArray, offset: Int, length: Int): Int {
        if (position >= size) return -1
        return channel.read(ByteBuffer.wrap(dst, offset, length), position)
    }
    override fun close() = channel.close()
}

/** A window [offset, offset+length) of a parent source, e.g. a STORED split APK inside a bundle. */
class SliceSource(private val parent: RandomAccessSource, private val offset: Long, length: Long) : RandomAccessSource {
    override val size: Long = length

    init {
        if (offset < 0 || length < 0 || offset + length > parent.size) {
            throw TruncatedException("slice $offset+$length outside parent size ${parent.size}")
        }
    }

    override fun read(position: Long, dst: ByteArray, offset: Int, length: Int): Int {
        if (position >= size) return -1
        val n = minOf(length.toLong(), size - position).toInt()
        return parent.read(this.offset + position, dst, offset, n)
    }
}
