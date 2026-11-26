package com.lam.sscanner.engine.zip

data class ZipEntryInfo(
    val name: String,
    val method: Int,
    val compressedSize: Long,
    val uncompressedSize: Long,
    val lfhOffset: Long,
    val dataOffset: Long,
    val flags: Int,
    val crc: Long,
)

/**
 * Result of the raw header pass. [tamper] lists proven contradictions (BadPack evidence);
 * [incomplete] explains why parsing could not finish (never evidence of tampering by itself).
 */
data class ZipInspection(val entries: List<ZipEntryInfo>, val tamper: List<String>, val incomplete: String?) {
    fun find(name: String): ZipEntryInfo? = entries.firstOrNull { it.name == name }
}
