package com.lam.sscanner.engine.adapters

import com.android.apksig.ApkVerifier
import com.android.apksig.util.DataSink
import com.android.apksig.util.DataSource
import com.lam.sscanner.engine.io.Hashing
import com.lam.sscanner.engine.io.RandomAccessSource
import com.lam.sscanner.engine.sign.CertInfo
import com.lam.sscanner.engine.sign.SignatureVerifier
import com.lam.sscanner.engine.sign.SignerSummary
import java.nio.ByteBuffer
import java.security.cert.X509Certificate

/** apksig-backed verification over our RandomAccessSource (no temp files). */
class ApkSigVerifier : SignatureVerifier {
    override fun verify(src: RandomAccessSource, minSdk: Int): SignerSummary = try {
        val result = ApkVerifier.Builder(SourceDataSource(src, 0, src.size))
            .setMinCheckedPlatformVersion(maxOf(minSdk, 1))
            .build()
            .verify()
        val certs = result.signerCertificates.map(::info)
        val lineage = result.signingCertificateLineage?.certificatesInLineage?.map { sha(it) }.orEmpty()
        SignerSummary(
            verified = result.isVerified,
            v1 = result.isVerifiedUsingV1Scheme,
            v2 = result.isVerifiedUsingV2Scheme,
            v3 = result.isVerifiedUsingV3Scheme,
            v4 = result.isVerifiedUsingV4Scheme,
            signers = certs,
            lineage = lineage,
            debugKey = certs.any { it.subject.contains("CN=Android Debug") },
            errors = result.errors.map { it.toString() }.take(10),
        )
    } catch (e: Exception) {
        SignerSummary(false, false, false, false, false, emptyList(), emptyList(), false, listOf("signature check failed: ${e.message}"))
    }

    private fun sha(c: X509Certificate) = Hashing.sha256Hex(c.encoded)
    private fun info(c: X509Certificate) = CertInfo(sha(c), c.subjectX500Principal.name, c.issuerX500Principal.name, c.notBefore.time, c.notAfter.time)

    private class SourceDataSource(private val src: RandomAccessSource, private val base: Long, private val len: Long) : DataSource {
        override fun size(): Long = len
        override fun feed(offset: Long, size: Long, sink: DataSink) {
            var done = 0L
            val buf = ByteArray(65536)
            while (done < size) {
                val n = minOf(buf.size.toLong(), size - done).toInt()
                val r = src.read(base + offset + done, buf, 0, n)
                if (r <= 0) throw java.io.IOException("short read")
                sink.consume(buf, 0, r)
                done += r
            }
        }
        override fun getByteBuffer(offset: Long, size: Int): ByteBuffer {
            val b = ByteArray(size)
            var done = 0
            while (done < size) {
                val r = src.read(base + offset + done, b, done, size - done)
                if (r <= 0) throw java.io.IOException("short read")
                done += r
            }
            return ByteBuffer.wrap(b)
        }
        override fun copyTo(offset: Long, size: Int, dest: ByteBuffer) { dest.put(getByteBuffer(offset, size)) }
        override fun slice(offset: Long, size: Long): DataSource = SourceDataSource(src, base + offset, size)
    }
}
