package com.lam.sscanner.engine.identity

import com.lam.sscanner.engine.BaselineLookup
import com.lam.sscanner.engine.report.Origin
import com.lam.sscanner.engine.report.Signal
import com.lam.sscanner.engine.sign.BaselineResult
import com.lam.sscanner.engine.sign.SignerBaseline
import com.lam.sscanner.engine.sign.SignerSummary

/** Is an app that claims to be a known brand the official app? (spec 5.4) */
object IdentityCheck {
    fun signals(claim: BrandClaim?, packageName: String?, signer: SignerSummary?, lookup: BaselineLookup?, storeInstalled: Boolean): List<Signal> {
        if (packageName == null) return emptyList()
        val c = claim ?: return emptyList()
        val b = c.brand
        val learned = runCatching { lookup?.officialPackages(b.id) }.getOrNull().orEmpty()
        val known = b.appPackages + learned
        val official = storeInstalled || packageName in known || b.inFamily(packageName)
        val says = describe(c)
        if (!official) {
            return if (known.isEmpty()) listOf(sig("identity:unverified_brand", "$says. LaM-SScanner can't confirm it's the official ${b.name} app"))
            else if (!c.strong) listOf(sig("identity:unverified_brand", "$says. It isn't an official ${b.name} package, but the name may only mention ${b.name}"))
            else listOf(sig("identity:fake_brand", "$says, but $packageName isn't an official ${b.name} package"))
        }
        val ref = runCatching { lookup?.officialSigners(packageName) }.getOrNull()
        val result = if (signer == null) BaselineResult.NO_BASELINE else SignerBaseline.compare(signer, ref)
        return listOf(when (result) {
            BaselineResult.MISMATCH -> sig("identity:fake_signed_copy",
                "$packageName is the official ${b.name} package, but this copy is signed with a different key than the genuine app from the store")
            BaselineResult.MATCH, BaselineResult.ROTATED_OK -> sig("identity:official_match", "signed with the same key as the genuine ${b.name} app from the store")
            BaselineResult.NO_BASELINE ->
                if (storeInstalled) sig("identity:official_match", "installed from the store (this copy is the reference for ${b.name})")
                else sig("identity:no_official_copy", "$packageName is an official ${b.name} package, but there's no copy from the store on this phone to compare keys")
        })
    }

    private fun describe(c: BrandClaim): String {
        val base = if (c.via == "name") "calls itself \"${c.matched}\"" else "its package ${c.matched} uses the ${c.brand.name} name"
        return if (c.fileNameAgrees) "$base (the file name too)" else base
    }

    private fun sig(id: String, evidence: String) = Signal(id, Origin.MANIFEST, evidence)
}
