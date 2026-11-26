package com.lam.sscanner.engine.adapters

import com.android.apksig.ApkSigner
import com.lam.sscanner.engine.io.ByteArraySource
import com.lam.sscanner.engine.testkit.AxmlBuilder
import com.lam.sscanner.engine.testkit.ZipBuilder
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.X509Certificate

/** CI-only: needs apksig. Builds a tiny APK, signs it, and checks scheme detection. */
class ApkSigVerifierTest {
    private fun unsigned(): File = File.createTempFile("lam-unsigned", ".apk").apply {
        writeBytes(ZipBuilder().add("AndroidManifest.xml", AxmlBuilder.manifest("com.example.t"), method = 0).add("classes.dex", ByteArray(112)).build())
    }

    private fun sign(v1: Boolean, v2: Boolean, v3: Boolean, cn: String): File {
        val (key, cert) = keyAndCert(cn)
        val cfg = ApkSigner.SignerConfig.Builder("k", key, listOf(cert)).build()
        val out = File.createTempFile("lam-signed", ".apk")
        ApkSigner.Builder(listOf(cfg)).setInputApk(unsigned()).setOutputApk(out)
            .setMinSdkVersion(24).setV1SigningEnabled(v1).setV2SigningEnabled(v2).setV3SigningEnabled(v3).build().sign()
        return out
    }

    /** Uses the JDK's keytool to mint a throwaway self-signed key (no internal JDK APIs). */
    private fun keyAndCert(cn: String): Pair<PrivateKey, X509Certificate> {
        val ks = File.createTempFile("lam-key", ".p12").also { it.delete() }
        val keytool = File(System.getProperty("java.home"), "bin/keytool").path
        val p = ProcessBuilder(keytool, "-genkeypair", "-keystore", ks.path, "-storetype", "PKCS12", "-storepass", "secret",
            "-keypass", "secret", "-alias", "k", "-keyalg", "RSA", "-keysize", "2048", "-validity", "2",
            "-dname", "CN=$cn, O=Android, C=US").redirectErrorStream(true).start()
        check(p.waitFor() == 0) { p.inputStream.bufferedReader().readText() }
        val store = KeyStore.getInstance("PKCS12").apply { ks.inputStream().use { load(it, "secret".toCharArray()) } }
        return store.getKey("k", "secret".toCharArray()) as PrivateKey to store.getCertificate("k") as X509Certificate
    }

    @Test fun detectsSchemes() {
        val v1only = ApkSigVerifier().verify(ByteArraySource(sign(true, false, false, "Dev").readBytes()), 24)
        assertTrue(v1only.errors.toString(), v1only.v1); assertFalse(v1only.v2)
        val modern = ApkSigVerifier().verify(ByteArraySource(sign(false, true, true, "Dev").readBytes()), 24)
        assertTrue(modern.v2 || modern.v3); assertTrue(modern.signers.isNotEmpty())
        val debug = ApkSigVerifier().verify(ByteArraySource(sign(false, true, false, "Android Debug").readBytes()), 24)
        assertTrue(debug.debugKey)
    }
}
