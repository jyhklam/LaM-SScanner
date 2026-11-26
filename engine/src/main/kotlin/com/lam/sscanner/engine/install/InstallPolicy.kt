package com.lam.sscanner.engine.install

import com.lam.sscanner.engine.io.Hashing
import com.lam.sscanner.engine.io.RandomAccessSource
import com.lam.sscanner.engine.report.CheckState
import com.lam.sscanner.engine.report.ScanReport
import com.lam.sscanner.engine.report.TargetKind
import com.lam.sscanner.engine.report.Tier
import java.io.OutputStream
import java.security.MessageDigest

enum class InstallOption { HIDDEN, CONFIRM, ALLOWED }

/**
 * Owner decision (blueprint §5.11): no Install on High risk; confirm on Caution; re-check the hash.
 * Review fix: an app the scanner couldn't fully read never gets a one-tap Install.
 */
object InstallPolicy {
    fun option(r: ScanReport): InstallOption {
        if (r.target.kind != TargetKind.APK && r.target.kind != TargetKind.BUNDLE) return InstallOption.HIDDEN
        val failed = r.coverage.checks.filter { it.state != CheckState.COMPLETED }.map { it.id }.toSet()
        val unreadable = r.coverage.checks.any { (it.id == "manifest" || it.id == "zip.headers") && it.state == CheckState.FAILED }
        if (unreadable) return InstallOption.HIDDEN
        if (r.target.kind == TargetKind.BUNDLE && "splits" in failed) return InstallOption.HIDDEN
        return when (r.score.tier) {
            Tier.HIGH -> InstallOption.HIDDEN
            Tier.CAUTION -> InstallOption.CONFIRM
            Tier.LOW -> if (failed.isEmpty()) InstallOption.ALLOWED else InstallOption.CONFIRM
        }
    }

    fun hashStillMatches(r: ScanReport, current: RandomAccessSource): Boolean {
        val expected = r.target.sha256 ?: return false
        return try { Hashing.sha256Hex(current) == expected } catch (e: Exception) { false }
    }

    /**
     * Copies [src] to [out] while hashing the exact bytes written; returns true only if they match [expectedSha].
     * Callers must abandon the install session when this returns false.
     */
    fun copyVerifying(src: RandomAccessSource, out: OutputStream, expectedSha: String): Boolean {
        val md = MessageDigest.getInstance("SHA-256")
        val buf = ByteArray(Hashing.BUFFER)
        var pos = 0L
        while (pos < src.size) {
            val n = src.read(pos, buf, 0, minOf(buf.size.toLong(), src.size - pos).toInt())
            if (n <= 0) return false
            md.update(buf, 0, n)
            out.write(buf, 0, n)
            pos += n
        }
        return Hashing.hex(md.digest()) == expectedSha
    }
}
