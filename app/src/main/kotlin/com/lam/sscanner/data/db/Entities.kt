package com.lam.sscanner.data.db

import androidx.room.Entity
import androidx.room.PrimaryKey
import com.lam.sscanner.engine.identity.OfficialRef

@Entity(tableName = "scans")
data class ScanRecordEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val createdAt: Long,
    val kind: String,
    val displayName: String,
    val source: String,
    val sha256: String?,
    val score: Int,
    val tier: String,
    val headline: String,
    val coverageComplete: Boolean,
    val reportJson: String,
    val sourceUri: String?,
    val packageName: String?,
    /** Content URI of the saved PDF report (Documents/LaM-SScanner), if one was saved. */
    val pdfUri: String? = null,
)

/** Link history keeps only scheme + host (+ "/…"), never full paths, queries or tokens. */
@Entity(tableName = "links")
data class LinkRecordEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val createdAt: Long,
    val storedForm: String,
    val verdict: String,
    val reasons: String,
)

@Entity(tableName = "baseline")
data class BaselineEntity(
    @PrimaryKey val packageName: String,
    val label: String,
    val versionCode: Long,
    val versionName: String?,
    val signerSha256: String,
    val installer: String?,
    val firstInstall: Long,
    val lastUpdate: Long,
    val savedAt: Long,
    /** Sensitive permissions it asked for (Checkup.sensitive); null for baselines saved before v1.10. */
    val permissions: String? = null,
)

@Entity(tableName = "expected_rules", primaryKeys = ["packageName", "ruleId"])
data class ExpectedRuleEntity(val packageName: String, val ruleId: String, val createdAt: Long)

@Entity(tableName = "trusted_signers", primaryKeys = ["packageName", "sha256"])
data class TrustedSignerEntity(val packageName: String, val sha256: String, val createdAt: Long)

/** The genuine copy of an app as learned from Play Store / HONOR App Market installs. Kept after uninstall. */
@Entity(tableName = "official_refs")
data class OfficialRefEntity(
    @PrimaryKey val packageName: String,
    val brandId: String?,
    val signers: String,
    val lineage: String,
    val label: String,
    val versionCode: Long,
    val firstSeen: Long,
    val lastSeen: Long,
)

fun OfficialRefEntity.toRef() = OfficialRef(packageName, brandId, split(signers).toSet(), split(lineage), label, versionCode, firstSeen, lastSeen)
fun OfficialRef.toEntity() = OfficialRefEntity(packageName, brandId, signers.sorted().joinToString(","), lineage.joinToString(","), label, versionCode, firstSeen, lastSeen)
private fun split(s: String) = s.split(',').filter { it.isNotEmpty() }
