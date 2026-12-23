package com.lam.sscanner.engine.dex

import com.lam.sscanner.engine.report.Origin
import com.lam.sscanner.engine.report.Signal

data class DexFindings(val signals: List<Signal>, val strings: List<StringHit>, val classCount: Int)

/**
 * Consumes classes one at a time (constant memory per class) and derives behaviour signals.
 * Code is tagged FIRST_PARTY (app's own package), LIBRARY (well-known platform libraries) or THIRD_PARTY (other SDKs).
 */
class DexAnalyzer(
    private val packageName: String,
    startupClasses: Set<String>,
    private val rules: DexRules,
    private val hasBackgroundLocationPermission: Boolean,
    /** Fully-qualified names of the app's launcher activities and aliases (its icon). */
    private val launchers: Set<String> = emptySet(),
) {
    private val root = packageName.split('.').take(2).joinToString(".")
    private val startup = startupClasses
    private val signals = LinkedHashMap<String, Signal>()
    private val strings = LinkedHashMap<String, StringHit>()
    private val superOf = HashMap<String, String>()
    private val sensorClasses = HashMap<String, String>()
    private val locationClasses = HashMap<String, String>()
    private val stickyCandidates = HashMap<String, String>()
    private var classCount = 0
    private var countedForObfuscation = 0
    private var shortNames = 0
    private var packer: String? = null

    fun markPacker(evidence: String) { packer = evidence }

    fun originOf(descriptor: String): Origin {
        val dotted = dotted(descriptor)
        return when {
            dotted.startsWith("$packageName.") || dotted.startsWith("$root.") -> Origin.FIRST_PARTY
            rules.knownLibraryPrefixes.any { dotted.startsWith(it) } -> Origin.LIBRARY
            // Shrunk/obfuscated code ("X.0xWB", "o.a", "b03.s") is the app's own build output, not an add-on SDK.
            isObfuscatedPackage(dotted) -> Origin.FIRST_PARTY
            else -> Origin.THIRD_PARTY
        }
    }

    fun accept(c: DexClass) {
        classCount++
        val origin = originOf(c.name)
        val dottedName = dotted(c.name)
        c.superName?.let { superOf[c.name] = it }

        rules.trackers.entries.firstOrNull { dottedName.startsWith(it.key) }?.let { add("tracker:${it.value}", origin, dottedName) }

        if (origin != Origin.LIBRARY) {
            countedForObfuscation++
            if (simpleName(c.name).length <= 2) shortNames++
        }
        val isStartup = startup.any { dottedName == it || dottedName.startsWith("$it$") }

        for (m in c.methods) {
            val where = "$dottedName.${m.name}"
            val markers = HashSet<String>()
            for (ref in m.invokes) {
                for (sig in rules.signalsFor(ref)) {
                    if (sig.startsWith("x:")) markers += sig
                    else if (sig == "api:ClipboardManager.getPrimaryClip" && m.name in PASTE_HANDLERS) continue // paste in a text field
                    else if (origin != Origin.LIBRARY || sig == "api:http") {
                        add(sig, origin, "$where → ${dotted(ref.owner)}.${ref.name}")
                        if (sig == "api:http" && origin != Origin.LIBRARY) add("api:http_app", origin, "$where → ${dotted(ref.owner)}.${ref.name}")
                    }
                }
            }
            if (origin != Origin.LIBRARY) {
                for (s in m.strings) stringSignals(s, origin, where, isStartup)
            }
            for (s in m.strings) collectString(s, origin)

            if ("x:loader" in markers && origin != Origin.LIBRARY) {
                add("api:dexloader", origin, where)
                add(if (origin == Origin.FIRST_PARTY) "fp:dexloader" else "sdk:dexloader", origin, where)
            }
            if (origin == Origin.THIRD_PARTY) {
                if ("Landroid/webkit/JavascriptInterface;" in m.annotations && "x:sensitive_io" in markers) {
                    add("sdk:jsbridge_sensitive", origin, "$where is callable from web pages and touches files/clipboard")
                }
                if ("x:webview_js" in markers && "x:set_visibility" in markers && (8 in m.intConsts || 4 in m.intConsts)) {
                    add("sdk:hidden_webview", origin, "$where runs a hidden WebView")
                }
            }
            // Only switching off the app's own icon (its launcher) is hiding; apps switch other parts on and off all the time.
            if (origin != Origin.LIBRARY && "x:component_state" in markers && 2 in m.intConsts && namesLauncher(m)) {
                add("dex:self_hide", origin, "$where disables an app component")
            }
            if ("x:sensor" in markers) sensorClasses[c.name] = where
            if ("x:location" in markers) locationClasses[c.name] = where
            if (m.name == "onStartCommand" && m.returnsConstTrue) stickyCandidates[c.name] = where
            if (origin != Origin.LIBRARY) {
                if ("Ljavax/net/ssl/X509TrustManager;" in c.interfaces && m.name == "checkServerTrusted" && m.instructionCount <= 1) {
                    add("dex:trust_all", origin, "$where accepts every certificate")
                }
                if ("Ljavax/net/ssl/HostnameVerifier;" in c.interfaces && m.name == "verify" && m.returnsConstTrue && m.instructionCount <= 2) {
                    add("dex:trust_all", origin, "$where accepts every hostname")
                }
            }
        }
    }

    fun finish(): DexFindings {
        for ((cls, where) in sensorClasses) if (isBackground(cls)) add("bg:sensor", originOf(cls), "$where records in the background")
        if (hasBackgroundLocationPermission) {
            for ((cls, where) in locationClasses) if (isBackground(cls)) add("bg:sensor", originOf(cls), "$where tracks location in the background")
        }
        for ((cls, where) in stickyCandidates) if (extends(cls, SERVICE)) add("dex:sticky", originOf(cls), "$where restarts itself (START_STICKY)")
        packer?.let { add("dex:obfuscation", Origin.NATIVE, "packer library $it") }
        if (countedForObfuscation >= 50 && shortNames * 100 >= countedForObfuscation * 40) {
            add("dex:obfuscation", Origin.FIRST_PARTY, "$shortNames of $countedForObfuscation classes have scrambled names")
        }
        return DexFindings(signals.values.toList(), strings.values.toList(), classCount)
    }

    private fun stringSignals(s: String, origin: Origin, where: String, isStartup: Boolean) {
        if (isStartup && s in rules.startupRedirects) add("startup:settings_redirect", origin, "$where opens $s")
        if (s in rules.developerSettings) add("intent:APPLICATION_DEVELOPMENT_SETTINGS", origin, "$where opens $s")
        if (s == "127.0.0.1" || s == "localhost" || s.startsWith("tcp:127.0.0.1") || s.contains("://127.0.0.1")) add("str:loopback", origin, "$where uses $s")
        if (s == "com.android.vending") add("str:com.android.vending", origin, "$where references Google Play")
        if (s.startsWith("content://sms") || s.startsWith("content://mms-sms") || s.startsWith("content://call_log")) add("api:sms_read", origin, "$where reads $s")
    }

    private fun collectString(s: String, origin: Origin) {
        if (strings.size >= MAX_STRINGS || s.length > 2048 || s in strings) return
        if (looksLikeEndpoint(s)) strings[s] = StringHit(s, origin)
    }

    private val launcherDescriptors = launchers.map { "L" + it.replace('.', '/') + ";" }.toSet()
    private fun namesLauncher(m: DexMethod) = m.strings.any { it in launchers } || m.types.any { it in launcherDescriptors }

    private fun isObfuscatedPackage(dotted: String): Boolean {
        val pkg = dotted.split('.').dropLast(1)
        if (pkg.isEmpty()) return true
        return pkg.all { it.length <= 3 } && pkg.first() !in PACKAGE_ROOTS
    }

    private fun isBackground(cls: String) = BACKGROUND.any { extends(cls, it) }

    private fun extends(cls: String, base: String): Boolean {
        var cur: String? = cls
        var depth = 0
        while (cur != null && depth++ < 12) {
            if (cur == base) return true
            cur = superOf[cur]
        }
        return false
    }

    private fun add(id: String, origin: Origin, evidence: String) {
        if (id !in signals) signals[id] = Signal(id, origin, evidence)
    }

    companion object {
        const val MAX_STRINGS = 5000
        private val PASTE_HANDLERS = setOf("onTextContextMenuItem", "onPaste", "paste", "onPrimaryClipChanged")
        private val PACKAGE_ROOTS = setOf("com", "org", "net", "io", "de", "uk", "me", "co", "cn", "ru", "jp", "edu", "gov", "app", "dev", "tv", "my")
        private const val SERVICE = "Landroid/app/Service;"
        private val BACKGROUND = listOf(
            SERVICE, "Landroid/content/BroadcastReceiver;", "Landroidx/work/Worker;", "Landroidx/work/CoroutineWorker;",
            "Landroidx/work/ListenableWorker;", "Landroid/app/job/JobService;", "Landroid/app/IntentService;",
        )
        private val IPV4 = Regex("""^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(:\d+)?$""")
        private val HOST = Regex("""^(?=.{4,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,24}(:\d+)?(/.*)?$""", RegexOption.IGNORE_CASE)

        fun dotted(descriptor: String) = descriptor.removePrefix("L").removeSuffix(";").replace('/', '.')

        fun simpleName(descriptor: String): String =
            descriptor.removeSuffix(";").substringAfterLast('/').substringAfterLast('$')

        fun looksLikeEndpoint(s: String): Boolean {
            if (s.contains("://")) return s.startsWith("http") || s.startsWith("ws")
            if (IPV4.matches(s)) return true
            return HOST.matches(s) && !s.endsWith(".java") && !s.endsWith(".kt") && !s.endsWith(".xml") &&
                !s.endsWith(".png") && !s.endsWith(".so") && !s.endsWith(".dex") && s.any { it.isLetter() } &&
                !s.substringBefore('/').endsWith(".class")
        }
    }
}
