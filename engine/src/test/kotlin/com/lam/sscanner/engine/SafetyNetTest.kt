package com.lam.sscanner.engine

import com.lam.sscanner.engine.dex.DexClass
import com.lam.sscanner.engine.dex.DexMethod
import com.lam.sscanner.engine.dex.MethodRef
import com.lam.sscanner.engine.io.ByteArraySource
import com.lam.sscanner.engine.report.ScanReport
import com.lam.sscanner.engine.report.Tier
import com.lam.sscanner.engine.sign.TrustedSigners
import com.lam.sscanner.engine.testkit.AxmlBuilder
import com.lam.sscanner.engine.testkit.AxmlBuilder.Companion.el
import com.lam.sscanner.engine.testkit.AxmlBuilder.Companion.launcher
import com.lam.sscanner.engine.testkit.FakeDexReader
import com.lam.sscanner.engine.testkit.FakeVerifier
import com.lam.sscanner.engine.testkit.ZipBuilder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Random

/**
 * Safety net for the false-alarm fixes: realistic malware patterns must stay High risk,
 * and a harmless app full of the old false-alarm triggers must not be.
 */
class SafetyNetTest {
    private val read: (String) -> String = { javaClass.classLoader.getResource(it)!!.readText() }
    private fun scanner(classes: List<DexClass> = emptyList()) =
        EngineFactory.fromAssets(read, FakeDexReader(mapOf("DEX1" to classes)), FakeVerifier())

    private fun m(name: String, vararg invokes: Pair<String, String>, strings: List<String> = emptyList(), ints: Set<Int> = emptySet(),
                  types: Set<String> = emptySet()) =
        DexMethod(name, emptySet(), invokes.map { MethodRef(it.first, it.second) }, strings, ints, 10, false, types)
    private fun c(name: String, vararg methods: DexMethod, sup: String = "Ljava/lang/Object;") = DexClass(name, sup, emptyList(), methods.toList())
    private fun random(n: Int, seed: Long = 1) = ByteArray(n).also { Random(seed).nextBytes(it) }

    private fun apk(pkg: String, perms: List<String>, comps: List<AxmlBuilder.El> = emptyList(), appAttrs: List<Pair<String, Any>> = emptyList(),
                    cfg: ZipBuilder.() -> Unit = {}) = ZipBuilder()
        .add("AndroidManifest.xml", AxmlBuilder.manifest(pkg, perms.map { "android.permission.$it" }, appAttrs, listOf(launcher(".Main")) + comps))
        .add("classes.dex", "DEX1".toByteArray()).apply(cfg).build()

    private fun scan(apk: ByteArray, classes: List<DexClass> = emptyList(), lookup: BaselineLookup? = null): ScanReport =
        scanner(classes).scanApkOrBundle("x.apk", "test", ByteArraySource(apk), lookup = lookup)

    private fun assertHigh(r: ScanReport, rule: String) {
        val ids = r.score.findings.filter { it.awarded > 0 }.map { it.ruleId }
        assertEquals(ids.toString(), Tier.HIGH, r.score.tier)
        assertTrue(ids.toString(), rule in ids)
    }

    @Test fun fakeBankAppStaysHigh() {
        val r = scan(apk("com.secure.m2u.update", listOf("INTERNET"), appAttrs = listOf("label" to "Maybank2u")))
        assertHigh(r, "CRIT_FAKE_BRAND_APP")
    }

    @Test fun otpStealerStaysHigh() {
        val sms = el("receiver", "name" to ".SmsRx", "exported" to true, children = listOf(el("intent-filter",
            children = listOf(el("action", "name" to "android.provider.Telephony.SMS_RECEIVED")))))
        val classes = listOf(
            c("Lcom/pos/tracking/SmsRx;", m("onReceive", "Lokhttp3/OkHttpClient;" to "newCall"), sup = "Landroid/content/BroadcastReceiver;"),
            c("Lcom/pos/tracking/Hide;", m("run", "Landroid/content/pm/PackageManager;" to "setComponentEnabledSetting",
                ints = setOf(2), types = setOf("Lcom/pos/tracking/Main;"))),
        )
        val r = scan(apk("com.pos.tracking", listOf("RECEIVE_SMS", "READ_SMS", "INTERNET"), listOf(sms)), classes)
        assertHigh(r, "HIGH_OTP_EXFIL")
        assertHigh(r, "HIGH_SELF_HIDE")
    }

    @Test fun hiddenAppDropperStaysHigh() {
        val inner = ZipBuilder().add("AndroidManifest.xml", "x").add("classes.dex", "dex\n035").build()
        val r = scan(apk("com.free.vpn.pro", listOf("INTERNET", "REQUEST_INSTALL_PACKAGES")) { add("assets/update.dat", inner, method = 0) })
        assertHigh(r, "CRIT_HIDDEN_ASSET_DROP")
    }

    @Test fun encryptedPayloadWithObfuscatedLoaderStaysHigh() {
        val loader = listOf(c("Lo/a;", m("b", "Ldalvik/system/DexClassLoader;" to "<init>")))
        val r = scan(apk("com.free.vpn.pro", listOf("INTERNET")) { add("assets/data.bin", random(16_384), method = 0) }, loader)
        assertHigh(r, "HIGH_ENCRYPTED_CODE")
    }

    @Test fun bankOverlayTrojanStaysHigh() {
        val acc = el("service", "name" to ".Acc", "permission" to "android.permission.BIND_ACCESSIBILITY_SERVICE")
        assertHigh(scan(apk("com.pos.parcel", listOf("SYSTEM_ALERT_WINDOW", "INTERNET"), listOf(acc))), "CRIT_BANK_OVERLAY")
    }

    @Test fun cardTapRelayStaysHigh() {
        val relay = listOf(c("Lcom/tap/pay/Relay;", m("run", "Landroid/nfc/tech/IsoDep;" to "transceive", "Ljava/net/Socket;" to "<init>")))
        assertHigh(scan(apk("com.tap.pay", listOf("NFC", "INTERNET")), relay), "CRIT_NFC_RELAY")
    }

    @Test fun repackedAppSharingAnotherDevelopersKeyIsHigh() {
        val lookup = object : BaselineLookup {
            override fun trusted(packageName: String): TrustedSigners? = null
            override fun expected(packageName: String): Set<String> = emptySet()
            override fun appsSignedBy(sha256: String) = setOf("net.osmand.plus", "com.tbig.playerpro.skin")
        }
        val classes = listOf(c("Lcom/tbig/playerpro/Tls;", m("x")))
        val r = scan(apk("com.tbig.playerpro", listOf("INTERNET"), appAttrs = listOf("usesCleartextTraffic" to true)), classes, lookup)
        val f = r.score.findings.first { it.ruleId == "HIGH_SHARED_KEY" }
        assertEquals(50, f.awarded)
        assertTrue(f.evidence.toString(), f.evidence.any { "net.osmand.plus" in it.evidence })
        assertTrue(f.evidence.toString(), f.evidence.none { "skin" in it.evidence })
    }

    @Test fun sameDevelopersOtherAppIsNotFlagged() {
        val lookup = object : BaselineLookup {
            override fun trusted(packageName: String): TrustedSigners? = null
            override fun expected(packageName: String): Set<String> = emptySet()
            override fun appsSignedBy(sha256: String) = setOf("com.tbig.playerpro", "com.tbig.playerpro.skin")
        }
        val r = scan(apk("com.tbig.playerpro", listOf("INTERNET")), lookup = lookup)
        assertTrue(r.score.findings.none { it.ruleId == "HIGH_SHARED_KEY" })
    }

    /** Everything here triggered a false alarm in v1.07 on genuine apps. */
    @Test fun harmlessAppWithOldFalseAlarmTriggersIsNotHigh() {
        val comps = listOf(
            el("service", "name" to ".Push", "exported" to false, children = listOf(el("intent-filter",
                children = listOf(el("action", "name" to "com.google.firebase.MESSAGING_EVENT"))))),
            el("receiver", "name" to "androidx.work.impl.background.systemalarm.RescheduleReceiver", "exported" to false, children = listOf(
                el("intent-filter", children = listOf(el("action", "name" to "android.intent.action.BOOT_COMPLETED"))))),
            el("receiver", "name" to ".Widget", "exported" to true, children = listOf(el("intent-filter",
                children = listOf(el("action", "name" to "android.appwidget.action.APPWIDGET_UPDATE"))))),
            el("activity", "name" to ".ShareTarget", "exported" to true, children = listOf(el("intent-filter",
                children = listOf(el("action", "name" to "android.intent.action.SEND"))))),
            el("service", "name" to ".Player", "exported" to true, children = listOf(el("intent-filter",
                children = listOf(el("action", "name" to "android.media.browse.MediaBrowserService"))))),
        )
        val so = ByteArray(64) + "su".toByteArray() + ByteArray(1) + "adb".toByteArray() + ByteArray(1) + "9.9.9.9".toByteArray() + ByteArray(64)
        val classes = listOf(
            c("Lcom/notes/pro/Edit;", m("onTextContextMenuItem", "Landroid/content/ClipboardManager;" to "getPrimaryClip")),
            c("Lcom/notes/pro/Settings;", m("toggle", "Landroid/content/pm/PackageManager;" to "setComponentEnabledSetting",
                strings = listOf("com.notes.pro.ShareTarget"), ints = setOf(2))),
            c("Lcom/notes/pro/Backup;", m("add", "Ljava/io/FileInputStream;" to "<init>")),
            c("Landroidx/media3/datasource/DefaultHttpDataSource;", m("close", "Ljava/net/HttpURLConnection;" to "disconnect")),
            c("Lcom/fasterxml/jackson/core/JsonFactory;", m("open", "Ljava/io/FileInputStream;" to "<init>", "Ljava/net/URL;" to "openStream")),
            c("Lcom/notes/pro/Dns;", m("servers", strings = listOf("9.9.9.9", "1.3.5.7", "168.63.129.16"))),
        )
        val apk = apk("com.notes.pro", listOf("INTERNET"), comps, listOf("name" to "com.pairip.application.Application")) {
            add("lib/arm64-v8a/libengine.so", so)
            add("assets/dexopt/baseline.prof", "pro\u0000010\u0000".toByteArray() + random(8192, 2), method = 0)
            add("assets/dexopt/baseline.profm", "prm\u0000002\u0000".toByteArray() + random(8192, 3), method = 0)
            add("assets/model.tflite", byteArrayOf(0x1c, 0, 0, 0) + "TFL3".toByteArray() + random(8192, 4), method = 0)
            add("assets/pack.zst", byteArrayOf(0x28, 0xb5.toByte(), 0x2f, 0xfd.toByte()) + random(8192, 5), method = 0)
        }
        val r = scan(apk, classes)
        val fired = r.score.findings.filter { it.awarded > 0 }.map { it.ruleId }
        val falseAlarms = listOf("MED_NATIVE_SHELL", "HIGH_WEBHOOK_C2", "MED_RAW_IP", "CRIT_HIDDEN_ASSET_DROP", "HIGH_ENCRYPTED_CODE",
            "HIGH_SELF_HIDE", "HIGH_FCM_C2_COMBO", "HIGH_FOREIGN_STARTUP", "MED_CLEARTEXT_IPC", "HIGH_BG_EXFIL")
        assertEquals(fired.toString(), emptyList<String>(), fired.filter { it in falseAlarms })
        assertTrue(fired.toString(), r.score.tier != Tier.HIGH)
    }

    @Test fun obfuscatedDownloaderStaysHigh() {
        // loads code it downloads later: no payload inside the APK
        val r = scan(apk("com.free.games", listOf("INTERNET")), listOf(c("Lo/a;", m("b", "Ldalvik/system/DexClassLoader;" to "<init>"))))
        assertHigh(r, "CRIT_SDK_DYN_LOAD")
    }

    @Test fun obfuscatedHiddenWebViewStaysHigh() {
        val ad = c("Lb03/s;", m("run", "Landroid/webkit/WebView;" to "loadUrl", "Landroid/webkit/WebView;" to "evaluateJavascript",
            "Landroid/webkit/WebView;" to "setVisibility", ints = setOf(8)))
        assertHigh(scan(apk("com.free.games", listOf("INTERNET")), listOf(ad)), "CRIT_SDK_DYN_LOAD")
    }

    @Test fun clipboardStealerStaysHigh() {
        val comps = listOf(el("receiver", "name" to ".Boot", "exported" to false, children = listOf(el("intent-filter",
            children = listOf(el("action", "name" to "android.intent.action.BOOT_COMPLETED"))))))
        val classes = listOf(c("Lcom/wallet/helper/Watch;", m("onPrimaryClipChanged",
            "Landroid/content/ClipboardManager;" to "getPrimaryClip", "Lokhttp3/OkHttpClient;" to "newCall")))
        assertHigh(scan(apk("com.wallet.helper", listOf("INTERNET", "REQUEST_INSTALL_PACKAGES"), comps), classes), "HIGH_BG_EXFIL")
    }

    @Test fun tlsCardRelayStaysHigh() {
        val relay = listOf(c("Lcom/tap/pay/Relay;", m("run", "Landroid/nfc/tech/IsoDep;" to "transceive", "Ljavax/net/ssl/SSLSocketFactory;" to "createSocket")))
        assertHigh(scan(apk("com.tap.pay", listOf("NFC", "INTERNET")), relay), "CRIT_NFC_RELAY")
    }
}
