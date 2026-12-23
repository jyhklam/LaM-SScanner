package com.lam.sscanner.engine.dex

import com.lam.sscanner.engine.report.Origin

data class MethodRef(val owner: String, val name: String)

/**
 * Summary of one method's bytecode. [returnsConstTrue] = the method's final `return` returns the literal 1
 * (true for booleans, START_STICKY for onStartCommand).
 */
data class DexMethod(
    val name: String,
    val annotations: Set<String>,
    val invokes: List<MethodRef>,
    val strings: List<String>,
    val intConsts: Set<Int>,
    val instructionCount: Int,
    val returnsConstTrue: Boolean,
    /** Classes the method names directly (const-class, new-instance), as descriptors like `Lcom/x/Main;`. */
    val types: Set<String> = emptySet(),
)

data class DexClass(val name: String, val superName: String?, val interfaces: List<String>, val methods: List<DexMethod>)

/** Streams classes from one DEX image to [visit]; implementations must not retain classes. */
fun interface DexReader {
    fun read(dexBytes: ByteArray, visit: (DexClass) -> Unit)
}

data class StringHit(val value: String, val origin: Origin)
