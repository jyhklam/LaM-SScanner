package com.lam.sscanner.engine.report

import com.lam.sscanner.engine.endpoints.EndpointSet
import com.lam.sscanner.engine.rules.ScoreResult
import com.lam.sscanner.engine.sign.SignerSummary

enum class Origin { FIRST_PARTY, THIRD_PARTY, LIBRARY, MANIFEST, ARCHIVE, NATIVE, SIGNATURE, FILE }

/** One piece of evidence emitted by an analyzer, e.g. `perm:READ_SMS`. */
data class Signal(val id: String, val origin: Origin, val evidence: String)

enum class Severity(val word: String) { CRITICAL("Critical"), HIGH("High"), MEDIUM("Medium"), LOW("Low"), INFO("Info") }

enum class CheckState { COMPLETED, PARTIAL, SKIPPED, FAILED }

data class CheckResult(val id: String, val state: CheckState, val reason: String? = null)

/** Scan coverage. Kept separate from the score: incomplete coverage never changes the tier. */
data class Coverage(val checks: List<CheckResult>) {
    val complete: Boolean get() = checks.all { it.state == CheckState.COMPLETED }
    val notCompleted: List<CheckResult> get() = checks.filter { it.state != CheckState.COMPLETED }
}

data class Finding(
    val ruleId: String,
    val severity: Severity,
    val points: Int,
    val awarded: Int,
    val suppressedBy: String?,
    val title: String,
    val why: String,
    val next: String,
    val evidence: List<Signal>,
) {
    val badge: String get() = if (severity == Severity.INFO) severity.word else "${severity.word} · +$points"
}

enum class Tier(val label: String) { LOW("Low risk"), CAUTION("Caution"), HIGH("High risk") }

enum class TargetKind { APK, BUNDLE, ATTACHMENT, INSTALLED_APP }

data class TargetInfo(
    val kind: TargetKind,
    val displayName: String,
    val sha256: String?,
    val sizeBytes: Long,
    val source: String,
)

data class ScanReport(
    val target: TargetInfo,
    val score: ScoreResult,
    val coverage: Coverage,
    val headline: String,
    val packageName: String?,
    val versionName: String?,
    val versionCode: Long?,
    val signer: SignerSummary?,
    val endpoints: EndpointSet?,
    val notes: List<String>,
    val scannedAt: Long,
    /** The app's own name, read from its manifest and resources.arsc (null when it couldn't be read). */
    val appLabel: String? = null,
    /** Installed-app scans: who installed it. */
    val installSource: com.lam.sscanner.engine.identity.InstallSource? = null,
)
