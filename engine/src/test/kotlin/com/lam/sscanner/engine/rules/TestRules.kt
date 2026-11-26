package com.lam.sscanner.engine.rules

import com.lam.sscanner.engine.report.Origin
import com.lam.sscanner.engine.report.Signal

object TestRules {
    val real: RuleSet by lazy {
        RuleSet.parse(TestRules::class.java.classLoader.getResource("rules/weights_v1_2.json")!!.readText())
    }
    fun sig(vararg ids: String) = ids.map { Signal(it, Origin.MANIFEST, it) }
}
