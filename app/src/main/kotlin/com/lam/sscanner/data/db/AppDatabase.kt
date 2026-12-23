package com.lam.sscanner.data.db

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase

@Database(
    entities = [ScanRecordEntity::class, LinkRecordEntity::class, BaselineEntity::class, ExpectedRuleEntity::class, TrustedSignerEntity::class,
        OfficialRefEntity::class],
    version = 4,
    exportSchema = false,
)
abstract class AppDatabase : RoomDatabase() {
    abstract fun scans(): ScanDao
    abstract fun links(): LinkDao
    abstract fun baseline(): BaselineDao
    abstract fun trust(): TrustDao
    abstract fun officialRefs(): OfficialRefDao

    companion object {
        /** v2 adds learned official app references. Existing history, baseline and trust are kept. */
        val MIGRATION_1_2 = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    "CREATE TABLE IF NOT EXISTS `official_refs` (`packageName` TEXT NOT NULL, `brandId` TEXT, `signers` TEXT NOT NULL, " +
                        "`lineage` TEXT NOT NULL, `label` TEXT NOT NULL, `versionCode` INTEGER NOT NULL, `firstSeen` INTEGER NOT NULL, " +
                        "`lastSeen` INTEGER NOT NULL, PRIMARY KEY(`packageName`))"
                )
            }
        }

        /** v3 remembers where each report's PDF was saved. */
        val MIGRATION_2_3 = object : Migration(2, 3) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE `scans` ADD COLUMN `pdfUri` TEXT")
            }
        }

        /** v4 remembers which sensitive permissions each app asked for when the baseline was saved. */
        val MIGRATION_3_4 = object : Migration(3, 4) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE `baseline` ADD COLUMN `permissions` TEXT")
            }
        }

        fun create(ctx: Context): AppDatabase =
            Room.databaseBuilder(ctx, AppDatabase::class.java, "lam-sscanner.db").addMigrations(MIGRATION_1_2, MIGRATION_2_3, MIGRATION_3_4).build()
    }
}
