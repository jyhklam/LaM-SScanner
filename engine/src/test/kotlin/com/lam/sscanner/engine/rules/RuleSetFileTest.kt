package com.lam.sscanner.engine.rules

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class RuleSetFileTest {
    @Test fun loadsAllWeights() {
        val expected = mapOf(
            "CRIT_DISGUISED_EXEC" to 95, "CRIT_CERT_MISMATCH" to 90, "CRIT_RAT_COMBO" to 90,
            "CRIT_AUTO_INSTALL_DROP" to 90, "CRIT_NFC_RELAY" to 85, "CRIT_BANK_OVERLAY" to 85,
            "CRIT_SDK_JS_BRIDGE" to 80, "CRIT_ADB_WIRELESS_HIJACK" to 80, "CRIT_SDK_DYN_LOAD" to 75,
            "CRIT_HIDDEN_ASSET_DROP" to 75, "CRIT_FAKE_VPN_BLIND" to 70, "CRIT_BADPACK_TAMPER" to 65,
            "CRIT_ZIP_DANGEROUS" to 65, "CRIT_FAKE_SIGNED_COPY" to 90, "CRIT_FAKE_BRAND_APP" to 90, "MED_UNVERIFIED_BRAND_APP" to 30,
            "HIGH_SESSION_DROPPER" to 55, "HIGH_FCM_C2_COMBO" to 55, "HIGH_OTP_EXFIL" to 55,
            "HIGH_BG_SENSOR_SPY" to 55, "HIGH_SMS_CALL_ABUSE" to 50, "HIGH_BG_EXFIL" to 50,
            "HIGH_NOTIF_WORM" to 50, "HIGH_SELF_HIDE" to 50, "HIGH_FIRST_PARTY_DROP" to 45,
            "HIGH_STARTUP_REDIRECT" to 45, "HIGH_WEBHOOK_C2" to 45, "HIGH_FOREIGN_STARTUP" to 40,
            "HIGH_ENCRYPTED_CODE" to 55, "HIGH_SHARED_KEY" to 50, "MED_RAW_IP" to 20,
            "CRIT_KNOWN_MALWARE" to 100, "HIGH_NESTED_DANGER" to 60, "HIGH_FAKE_SITE" to 55, "MED_PACKER" to 20, "LOW_NEW_KEY" to 10,
            "MED_PDF_ACTIVE" to 30, "MED_VPN_SERVICE_UNEXP" to 30, "MED_ALL_FILES" to 25,
            "MED_INSTALL_PKGS" to 25, "MED_DEBUG_BUILD" to 25, "MED_NATIVE_SHELL" to 25,
            "MED_OBFUSCATION" to 20, "MED_WEAK_TLS" to 20, "MED_CLEARTEXT_IPC" to 15, "MED_V1_SIGNING" to 15,
            "LOW_BG_SYNC" to 5, "LOW_ALLOW_BACKUP" to 5, "LOW_TRACKER_SDK" to 3, "LOW_INTERNET" to 2,
        )
        val rs = TestRules.real
        assertEquals(expected, rs.rules.associate { it.id to it.points })
        assertTrue(rs.rules.all { it.title.isNotBlank() && it.why.isNotBlank() && it.next.isNotBlank() })
        assertEquals(15, rs.rules.first { it.id == "LOW_TRACKER_SDK" }.cap)
        // every suppress target exists
        val ids = rs.rules.map { it.id }.toSet()
        assertTrue(rs.rules.flatMap { it.suppresses }.all { it in ids })
    }

    @Test fun printedRulesVersionMatchesTheFile() {
        val json = kotlinx.serialization.json.Json.parseToJsonElement(javaClass.classLoader.getResource("rules/weights_v1_2.json")!!.readText())
        assertEquals(com.lam.sscanner.engine.EngineInfo.WEIGHTS_VERSION,
            (json as kotlinx.serialization.json.JsonObject)["weightsVersion"]!!.toString().trim('"'))
    }
}
