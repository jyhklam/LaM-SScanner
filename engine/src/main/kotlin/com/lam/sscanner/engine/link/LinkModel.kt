package com.lam.sscanner.engine.link

import com.lam.sscanner.engine.report.Severity

enum class LinkVerdict(val label: String) {
    DESTINATION_UNKNOWN("Destination unknown"),
    SUSPICIOUS_LINK("Suspicious link"),
    NO_SUSPICIOUS_INDICATORS_OFFLINE("No suspicious indicators found (offline)"),
    UNSUPPORTED("Unsupported link"),
}

enum class LinkReason(val severity: Severity, val title: String, val why: String) {
    BRAND_IMPERSONATION(Severity.CRITICAL, "Pretends to be a known brand", "The brand name is only decoration; the address really belongs to someone else."),
    LOOKALIKE_CHARACTERS(Severity.CRITICAL, "Look-alike letters", "Some letters only look like a familiar name (for example 'rn' instead of 'm', or Cyrillic letters)."),
    EMBEDDED_CREDENTIALS(Severity.CRITICAL, "Hidden real address", "Everything before the '@' is ignored by your browser; the link actually goes to the part after it."),
    RAW_IP(Severity.HIGH, "Bare number address", "The link uses a numeric address instead of a name. Real banks and couriers don't do this."),
    APK_DOWNLOAD(Severity.HIGH, "Downloads an app", "Opening this link downloads an Android app file."),
    MIXED_SCRIPT(Severity.HIGH, "Mixed alphabets", "The address mixes letters from different alphabets, a common disguise."),
    PUNYCODE(Severity.MEDIUM, "Special characters in the address", "The address uses non-English characters, so it may not be what it looks like."),
    SUSPICIOUS_TLD(Severity.MEDIUM, "Unusual web address ending", "This address ending is cheap and common in scams. Malaysian banks use .com.my."),
    PLAIN_HTTP(Severity.MEDIUM, "Not encrypted", "The link uses http://, so anything you type can be read on the way."),
    SHORTENER(Severity.MEDIUM, "Hidden destination", "Short links can point anywhere, including fake bank or parcel pages."),
    UNSUPPORTED_SCHEME(Severity.INFO, "Not a web link", "This opens another app or runs code. LaM-SScanner will show it as text only."),
    MALFORMED(Severity.INFO, "Broken address", "This address isn't valid, so it was not checked further."),
}

data class OfficialBrand(
    val id: String,
    val name: String,
    val domains: List<String>,
    val keywords: List<String>,
    val appPackage: String?,
    val officialUrl: String?,
)

data class LinkResult(
    val scheme: String?,
    val asciiHost: String?,
    val unicodeHost: String?,
    val registrableDomain: String?,
    val verdict: LinkVerdict,
    val reasons: List<LinkReason>,
    val checksRun: List<String>,
    val brand: OfficialBrand?,
    val officialMatch: Boolean,
    val storedForm: String,
    val browserHandoffAllowed: Boolean,
    val url: String,
)
