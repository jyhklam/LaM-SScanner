package com.lam.sscanner.data.repo

import com.lam.sscanner.data.db.AppDatabase
import com.lam.sscanner.data.db.LinkRecordEntity
import com.lam.sscanner.engine.link.LinkInspector
import com.lam.sscanner.engine.link.LinkResult
import com.lam.sscanner.engine.link.UrlExtractor
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.withContext

class LinkRepository(private val db: AppDatabase, private val inspector: () -> LinkInspector) {
    fun extract(text: String): List<String> = UrlExtractor.extract(text)

    /** Inspects offline and stores only the scheme + host form (no path, query, fragment or credentials). */
    suspend fun inspect(url: String): LinkResult = withContext(Dispatchers.Default) {
        val r = inspector().inspect(url)
        withContext(Dispatchers.IO) {
            db.links().insert(LinkRecordEntity(createdAt = System.currentTimeMillis(), storedForm = r.storedForm,
                verdict = r.verdict.name, reasons = r.reasons.joinToString(",") { it.name }))
        }
        r
    }

    fun recent(limit: Int = 30): Flow<List<LinkRecordEntity>> = db.links().recent(limit)
}
