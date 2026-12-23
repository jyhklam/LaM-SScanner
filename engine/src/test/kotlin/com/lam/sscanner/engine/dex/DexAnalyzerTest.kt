package com.lam.sscanner.engine.dex

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DexAnalyzerTest {
    private val rules = DexRules.load { DexAnalyzerTest::class.java.classLoader.getResource(it)!!.readText() }

    private fun m(name: String = "run", invokes: List<Pair<String, String>> = emptyList(), strings: List<String> = emptyList(),
                  ints: Set<Int> = emptySet(), count: Int = 10, annotations: Set<String> = emptySet(), retTrue: Boolean = false,
                  types: Set<String> = emptySet()) =
        DexMethod(name, annotations, invokes.map { MethodRef(it.first, it.second) }, strings, ints, count, retTrue, types)

    private fun c(name: String, vararg methods: DexMethod, sup: String? = "Ljava/lang/Object;", ifaces: List<String> = emptyList()) =
        DexClass(name, sup, ifaces, methods.toList())

    private fun run(vararg classes: DexClass, pkg: String = "com.example.app", startup: Set<String> = emptySet(),
                    bgLocation: Boolean = false, packer: Boolean = false, launchers: Set<String> = emptySet()): Set<String> {
        val a = DexAnalyzer(pkg, startup, rules, bgLocation, launchers)
        if (packer) a.markPacker("libjiagu.so")
        classes.forEach(a::accept)
        return a.finish().signals.map { it.id }.toSet()
    }

    private val loader = "Ldalvik/system/DexClassLoader;" to "<init>"

    @Test fun mediaProjectionPlusAccessibilityGestureSignals() {
        val s = run(c("Lcom/example/app/Spy;", m(invokes = listOf(
            "Landroid/media/projection/MediaProjectionManager;" to "createScreenCaptureIntent",
            "Landroid/accessibilityservice/AccessibilityService;" to "dispatchGesture"))))
        assertTrue("api:MediaProjection" in s)
        assertTrue("api:Accessibility.dispatchGesture" in s)
    }

    @Test fun knownLibraryDexLoaderIsNotSdkLoader() {
        val s = run(c("Lcom/google/android/gms/dynamite/DynamiteModule;", m(invokes = listOf(loader))))
        assertFalse("sdk:dexloader" in s); assertFalse("api:dexloader" in s); assertFalse("fp:dexloader" in s)
    }

    @Test fun unknownSdkDexLoaderFlagged() {
        val s = run(c("Lcom/adx/mob/Loader;", m(invokes = listOf(loader))))
        assertTrue("sdk:dexloader" in s); assertTrue("api:dexloader" in s); assertFalse("fp:dexloader" in s)
    }

    @Test fun firstPartyDexLoader() {
        val s = run(c("Lcom/example/core/Boot;", m(invokes = listOf(loader))))
        assertTrue("fp:dexloader" in s); assertFalse("sdk:dexloader" in s)
    }

    @Test fun jsBridgeInSdkReadingFile() {
        val s = run(c("Lcom/spin/ok/Bridge;", m(name = "getFiles", annotations = setOf("Landroid/webkit/JavascriptInterface;"),
            invokes = listOf("Ljava/io/File;" to "listFiles"))))
        assertTrue("sdk:jsbridge_sensitive" in s)
    }

    @Test fun jsBridgeFirstPartyNotSdkSignal() {
        val s = run(c("Lcom/example/app/Bridge;", m(annotations = setOf("Landroid/webkit/JavascriptInterface;"),
            invokes = listOf("Ljava/io/File;" to "listFiles"))))
        assertFalse("sdk:jsbridge_sensitive" in s)
    }

    @Test fun hiddenWebViewInSdk() {
        val s = run(c("Lcom/adx/mob/Hidden;", m(invokes = listOf("Landroid/webkit/WebView;" to "loadUrl", "Landroid/webkit/WebView;" to "setVisibility"), ints = setOf(8))))
        assertTrue("sdk:hidden_webview" in s)
    }

    @Test fun sdkHidingASpinnerIsNotHiddenWebView() {
        // a checkout SDK loads a page and hides its progress spinner (a plain View) — common and harmless
        val s = run(c("Lcom/pay/sdk/Checkout;", m(invokes = listOf("Landroid/webkit/WebView;" to "loadUrl", "Landroid/view/View;" to "setVisibility"), ints = setOf(8))))
        assertFalse("sdk:hidden_webview" in s)
    }

    @Test fun selfHideNeedsConst2AndTheLauncher() {
        val call = listOf("Landroid/content/pm/PackageManager;" to "setComponentEnabledSetting")
        val launcher = setOf("com.example.app.Main")
        assertTrue("dex:self_hide" in run(c("Lcom/example/app/X;", m(invokes = call, ints = setOf(2, 1), types = setOf("Lcom/example/app/Main;"))), launchers = launcher))
        assertTrue("dex:self_hide" in run(c("Lcom/example/app/X;", m(invokes = call, ints = setOf(2), strings = listOf("com.example.app.Main"))), launchers = launcher))
        assertFalse("dex:self_hide" in run(c("Lcom/example/app/X;", m(invokes = call, ints = setOf(1), types = setOf("Lcom/example/app/Main;"))), launchers = launcher))
        // getComponentName() inside the launcher activity itself names no class
        assertTrue("dex:self_hide" in run(c("Lcom/example/app/Main;", m(invokes = call, ints = setOf(2))), launchers = launcher))
        assertTrue("dex:self_hide" in run(c("Lcom/example/app/Main\$1;", m(invokes = call, ints = setOf(2))), launchers = launcher))
        // switching off some other part of the app (v1.07 flagged this on Claude, Facebook, OsmAnd, Flexcil)
        assertFalse("dex:self_hide" in run(c("Lcom/example/app/X;", m(invokes = call, ints = setOf(2), strings = listOf("com.example.app.ShareTarget"))), launchers = launcher))
    }

    @Test fun obfuscatedCodeKeepsTheAddOnChecks() {
        // scrambled names are free for malware (R8 default), so they must not switch the add-on checks off
        val a = DexAnalyzer("com.facebook.katana", emptySet(), rules, false)
        assertEquals(com.lam.sscanner.engine.report.Origin.THIRD_PARTY, a.originOf("Lo/a;"))
        assertEquals(com.lam.sscanner.engine.report.Origin.THIRD_PARTY, a.originOf("Lcom/adx/mob/Loader;"))
        assertEquals(com.lam.sscanner.engine.report.Origin.LIBRARY, a.originOf("Lcom/fasterxml/jackson/core/JsonFactory;"))
        assertEquals(com.lam.sscanner.engine.report.Origin.LIBRARY, a.originOf("Lcom/airbnb/lottie/k;"))
    }

    @Test fun pasteInATextFieldIsNotClipboardSnooping() {
        val clip = listOf("Landroid/content/ClipboardManager;" to "getPrimaryClip")
        assertFalse("api:ClipboardManager.getPrimaryClip" in run(c("Lcom/example/app/Edit;", m(name = "onTextContextMenuItem", invokes = clip))))
        assertTrue("api:ClipboardManager.getPrimaryClip" in run(c("Lcom/example/app/Spy;", m(name = "poll", invokes = clip))))
        // OnPrimaryClipChangedListener is how clipboard stealers watch what you copy
        assertTrue("api:ClipboardManager.getPrimaryClip" in run(c("Lcom/example/app/Spy;", m(name = "onPrimaryClipChanged", invokes = clip))))
        assertTrue("api:ClipboardManager.getPrimaryClip" in run(c("Lcom/example/app/Spy;", m(name = "paste", invokes = clip))))
    }

    @Test fun libraryHttpIsNotTheAppsOwnUpload() {
        val s = run(c("Landroidx/media3/X;", m(invokes = listOf("Ljava/net/HttpURLConnection;" to "disconnect"))))
        assertTrue("api:http" in s); assertFalse("api:http_app" in s)
        assertTrue("api:http_app" in run(c("Lcom/example/app/Up;", m(invokes = listOf("Lokhttp3/OkHttpClient;" to "newCall")))))
    }

    @Test fun cardTransceiveAndPlainSocketsAreSeparateFromTls() {
        val s = run(c("Lcom/example/app/R;", m(invokes = listOf("Landroid/nfc/tech/IsoDep;" to "transceive", "Ljavax/net/ssl/SSLSocketFactory;" to "createSocket"))))
        assertTrue("api:IsoDep.transceive" in s); assertFalse("api:Socket" in s)
    }

    @Test fun trustAllManager() {
        val s = run(c("Lcom/example/app/Trust;", m(name = "checkServerTrusted", count = 1),
            ifaces = listOf("Ljavax/net/ssl/X509TrustManager;")))
        assertTrue("dex:trust_all" in s)
        val v = run(c("Lcom/example/app/V;", m(name = "verify", count = 2, retTrue = true), ifaces = listOf("Ljavax/net/ssl/HostnameVerifier;")))
        assertTrue("dex:trust_all" in v)
        val ok = run(c("Lcom/example/app/Real;", m(name = "checkServerTrusted", count = 40), ifaces = listOf("Ljavax/net/ssl/X509TrustManager;")))
        assertFalse("dex:trust_all" in ok)
    }

    @Test fun bgSensorViaIndirectService() {
        val s = run(
            c("Lcom/example/app/BaseSvc;", sup = "Landroid/app/Service;"),
            c("Lcom/example/app/A;", m(invokes = listOf("Landroid/media/AudioRecord;" to "startRecording")), sup = "Lcom/example/app/BaseSvc;"),
        )
        assertTrue("bg:sensor" in s)
        val fg = run(c("Lcom/example/app/Act;", m(invokes = listOf("Landroid/media/AudioRecord;" to "startRecording")), sup = "Landroid/app/Activity;"))
        assertFalse("bg:sensor" in fg)
    }

    @Test fun bgLocationNeedsPermission() {
        val cls = c("Lcom/example/app/W;", m(invokes = listOf("Landroid/location/LocationManager;" to "requestLocationUpdates")), sup = "Landroidx/work/Worker;")
        assertFalse("bg:sensor" in run(cls))
        assertTrue("bg:sensor" in run(cls, bgLocation = true))
    }

    @Test fun stickyService() {
        val s = run(c("Lcom/example/app/S;", m(name = "onStartCommand", ints = setOf(1), retTrue = true), sup = "Landroid/app/Service;"))
        assertTrue("dex:sticky" in s)
    }

    @Test fun startupRedirectOnlyInStartupClasses() {
        val str = listOf("android.settings.ACCESSIBILITY_SETTINGS")
        assertTrue("startup:settings_redirect" in run(c("Lcom/example/app/Main\$1;", m(strings = str)), startup = setOf("com.example.app.Main")))
        assertFalse("startup:settings_redirect" in run(c("Lcom/example/app/Settings;", m(strings = str)), startup = setOf("com.example.app.Main")))
    }

    @Test fun devSettingsAndLoopbackStrings() {
        val s = run(c("Lcom/example/app/X;", m(strings = listOf("android.settings.APPLICATION_DEVELOPMENT_SETTINGS", "127.0.0.1", "com.android.vending"))))
        assertTrue(setOf("intent:APPLICATION_DEVELOPMENT_SETTINGS", "str:loopback", "str:com.android.vending").all { it in s })
    }

    @Test fun smsContentUriIsSmsRead() {
        assertTrue("api:sms_read" in run(c("Lcom/example/app/X;", m(strings = listOf("content://sms/inbox")))))
    }

    @Test fun trackerCountedOncePerId() {
        val a = DexAnalyzer("com.example.app", emptySet(), rules, false)
        a.accept(c("Lcom/appsflyer/A;")); a.accept(c("Lcom/appsflyer/B;")); a.accept(c("Lcom/adjust/sdk/C;"))
        val ids = a.finish().signals.filter { it.id.startsWith("tracker:") }.map { it.id }
        assertEquals(listOf("tracker:adjust", "tracker:appsflyer"), ids.sorted())
    }

    @Test fun obfuscationThreshold() {
        val many = (0 until 60).map { c("Lcom/example/app/${('a' + it % 26)}${it / 26};") }.toTypedArray()
        assertTrue("dex:obfuscation" in run(*many))
        val named = (0 until 60).map { c("Lcom/example/app/ReadableName$it;") }.toTypedArray()
        assertFalse("dex:obfuscation" in run(*named))
        assertTrue("dex:obfuscation" in run(packer = true))
    }

    @Test fun httpCountsFromLibraryToo() {
        assertTrue("api:http" in run(c("Lokhttp3/internal/X;", m(invokes = listOf("Ljava/net/HttpURLConnection;" to "connect")))))
    }

    @Test fun urlStringsCollected() {
        val a = DexAnalyzer("com.example.app", emptySet(), rules, false)
        a.accept(c("Lcom/example/app/Net;", m(strings = listOf("https://api.example.com/v1", "hello world", "185.12.33.4"))))
        val hits = a.finish().strings.map { it.value }
        assertTrue("https://api.example.com/v1" in hits); assertTrue("185.12.33.4" in hits); assertFalse("hello world" in hits)
    }
}
