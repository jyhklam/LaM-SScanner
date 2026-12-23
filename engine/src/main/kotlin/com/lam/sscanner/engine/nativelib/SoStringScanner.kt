package com.lam.sscanner.engine.nativelib

import com.lam.sscanner.engine.dex.StringHit
import com.lam.sscanner.engine.report.Origin
import com.lam.sscanner.engine.report.Signal
import java.io.InputStream

data class SoResult(val signals: List<Signal>, val strings: List<StringHit>, val truncated: Boolean)

/** Extracts printable strings from native libraries in fixed 64 KB chunks (never loads the whole file). */
object SoStringScanner {
    const val CHUNK = 65536
    private const val MAX_RUN = 4096
    private val URL = Regex("""(?:https?|wss?)://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{3,}""")
    private val IP = Regex("""\b(?:\d{1,3}\.){3}\d{1,3}\b""")
    // Only real root/shell commands. Bare "su"/"adb" and "/system/bin/sh" turn up by chance in big libraries
    // (ONNX, Qt, Chromium, libc++), so they are not evidence on their own.
    // Whole commands only: "which su" must not match "which supports", "/sbin/su" not "/sbin/sudo".
    private val SHELL_COMMANDS = listOf("/system/xbin/su", "/system/bin/su", "/sbin/su", "/su/bin/su", "which su", "adb shell",
        "getevent", "sendevent").map { Regex("(?<![A-Za-z0-9_])" + Regex.escape(it) + "(?![A-Za-z0-9_])") }
    private val SHELL_SUBSTRINGS = listOf("magisk")

    fun scan(input: InputStream, origin: String, maxBytes: Long): SoResult {
        val buf = ByteArray(CHUNK)
        val run = StringBuilder()
        var total = 0L
        var truncated = false
        val signals = LinkedHashMap<String, Signal>()
        val strings = LinkedHashMap<String, StringHit>()

        fun flush() {
            if (run.length >= 2) {
                val s = run.toString()
                val shell = SHELL_SUBSTRINGS.any { it in s } || SHELL_COMMANDS.any { it.containsMatchIn(s) }
                if (shell && "native:shell" !in signals) signals["native:shell"] = Signal("native:shell", Origin.NATIVE, "$origin contains \"${s.take(80)}\"")
                if (s.length >= 6 && strings.size < 2000) {
                    URL.findAll(s).forEach { strings.putIfAbsent(it.value, StringHit(it.value, Origin.NATIVE)) }
                    IP.findAll(s).forEach { m -> if (URL.find(s) == null) strings.putIfAbsent(m.value, StringHit(m.value, Origin.NATIVE)) }
                }
            }
            run.setLength(0)
        }

        while (true) {
            if (total >= maxBytes) { truncated = input.read() >= 0; break }
            val n = input.read(buf, 0, minOf(CHUNK.toLong(), maxBytes - total).toInt())
            if (n < 0) break
            total += n
            for (i in 0 until n) {
                val c = buf[i].toInt() and 0xff
                if (c in 0x20..0x7e) { if (run.length < MAX_RUN) run.append(c.toChar()) } else flush()
            }
        }
        flush()
        return SoResult(signals.values.toList(), strings.values.toList(), truncated)
    }
}
