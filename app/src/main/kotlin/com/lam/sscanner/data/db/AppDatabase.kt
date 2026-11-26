package com.lam.sscanner.data.db

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase

@Database(
    entities = [ScanRecordEntity::class, LinkRecordEntity::class, BaselineEntity::class, ExpectedRuleEntity::class, TrustedSignerEntity::class],
    version = 1,
    exportSchema = false,
)
abstract class AppDatabase : RoomDatabase() {
    abstract fun scans(): ScanDao
    abstract fun links(): LinkDao
    abstract fun baseline(): BaselineDao
    abstract fun trust(): TrustDao

    companion object {
        fun create(ctx: Context): AppDatabase =
            Room.databaseBuilder(ctx, AppDatabase::class.java, "lam-sscanner.db").fallbackToDestructiveMigration().build()
    }
}
