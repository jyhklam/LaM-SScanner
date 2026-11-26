package com.lam.sscanner.engine.io

class BudgetExceeded(val reason: String) : RuntimeException(reason)

/** Shared per-scan limits: total inflated bytes and wall-clock time. */
class ScanBudget(
    val maxInflateBytes: Long = 512L shl 20,
    val deadlineMillis: Long = 300_000,
    private val clock: () -> Long = System::currentTimeMillis,
) {
    private val start = clock()
    private var inflated = 0L

    fun chargeInflate(n: Long) {
        inflated += n
        if (inflated > maxInflateBytes) throw BudgetExceeded("scan exceeded ${maxInflateBytes shr 20} MB decompression budget")
    }

    fun checkTime() {
        if (clock() - start > deadlineMillis) throw BudgetExceeded("scan exceeded ${deadlineMillis / 1000} s time limit")
    }
}
