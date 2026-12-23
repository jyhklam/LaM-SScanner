package com.lam.sscanner.engine

import org.junit.Assert.assertEquals
import org.junit.Test

class EngineInfoTest {
    @Test fun rulesSchemaIs13() {
        assertEquals("sscanner.rules/1.3", EngineInfo.RULES_SCHEMA)
        assertEquals("1.3", EngineInfo.WEIGHTS_VERSION)
    }
}
