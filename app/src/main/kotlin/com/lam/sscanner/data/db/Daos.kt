package com.lam.sscanner.data.db

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface ScanDao {
    @Insert suspend fun insert(e: ScanRecordEntity): Long
    @Query("SELECT * FROM scans WHERE id = :id") suspend fun get(id: Long): ScanRecordEntity?
    @Query("SELECT * FROM scans ORDER BY createdAt DESC LIMIT :limit") fun recent(limit: Int): Flow<List<ScanRecordEntity>>
    @Query("SELECT * FROM scans WHERE packageName = :pkg ORDER BY createdAt DESC LIMIT 1") fun latestFor(pkg: String): Flow<ScanRecordEntity?>
    @Query("SELECT packageName, tier, headline, score, MAX(createdAt) AS createdAt FROM scans WHERE packageName IS NOT NULL GROUP BY packageName")
    fun latestPerPackage(): Flow<List<PackageResult>>
    @Query("DELETE FROM scans WHERE id = :id") suspend fun delete(id: Long)
    @Query("UPDATE scans SET pdfUri = :uri WHERE id = :id") suspend fun setPdfUri(id: Long, uri: String)
}

data class PackageResult(val packageName: String, val tier: String, val headline: String, val score: Int, val createdAt: Long)

@Dao
interface LinkDao {
    @Insert suspend fun insert(e: LinkRecordEntity): Long
    @Query("SELECT * FROM links ORDER BY createdAt DESC LIMIT :limit") fun recent(limit: Int): Flow<List<LinkRecordEntity>>
}

@Dao
interface BaselineDao {
    @Insert(onConflict = OnConflictStrategy.REPLACE) suspend fun upsert(rows: List<BaselineEntity>)
    @Query("DELETE FROM baseline") suspend fun clear()
    @Query("SELECT * FROM baseline") fun all(): Flow<List<BaselineEntity>>
}

@Dao
interface OfficialRefDao {
    @Query("SELECT * FROM official_refs WHERE packageName = :pkg") fun get(pkg: String): OfficialRefEntity?
    @Query("SELECT packageName FROM official_refs WHERE brandId = :brandId") fun packagesForBrand(brandId: String): List<String>
    @Insert(onConflict = OnConflictStrategy.REPLACE) suspend fun upsert(rows: List<OfficialRefEntity>)
}

@Dao
interface TrustDao {
    @Insert(onConflict = OnConflictStrategy.REPLACE) suspend fun addExpected(e: ExpectedRuleEntity)
    @Query("DELETE FROM expected_rules WHERE packageName = :pkg AND ruleId = :rule") suspend fun removeExpected(pkg: String, rule: String)
    @Query("SELECT * FROM expected_rules ORDER BY packageName") fun expected(): Flow<List<ExpectedRuleEntity>>
    @Query("SELECT ruleId FROM expected_rules WHERE packageName = :pkg") fun expectedFor(pkg: String): List<String>

    @Insert(onConflict = OnConflictStrategy.REPLACE) suspend fun addTrusted(e: TrustedSignerEntity)
    @Query("DELETE FROM trusted_signers WHERE packageName = :pkg AND sha256 = :sha") suspend fun removeTrusted(pkg: String, sha: String)
    @Query("SELECT * FROM trusted_signers ORDER BY packageName") fun trusted(): Flow<List<TrustedSignerEntity>>
    @Query("SELECT sha256 FROM trusted_signers WHERE packageName = :pkg") fun trustedFor(pkg: String): List<String>
}
