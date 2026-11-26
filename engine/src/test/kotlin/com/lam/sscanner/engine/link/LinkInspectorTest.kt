package com.lam.sscanner.engine.link

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class LinkInspectorTest {
    private val li = LinkInspector.fromResources()

    @Test fun brandInSubdomain() {
        val r = li.inspect("https://maybank2u.com.my-secure.verify-login.xyz/login")
        assertEquals(LinkVerdict.SUSPICIOUS_LINK, r.verdict)
        assertTrue(r.reasons.containsAll(listOf(LinkReason.BRAND_IMPERSONATION, LinkReason.SUSPICIOUS_TLD)))
        assertEquals("verify-login.xyz", r.registrableDomain)
        assertEquals("maybank", r.brand?.id)
        assertFalse(r.officialMatch)
        assertTrue(r.browserHandoffAllowed)
    }

    @Test fun officialHostClean() {
        val r = li.inspect("https://www.pos.com.my/send/ratecard")
        assertEquals(LinkVerdict.NO_SUSPICIOUS_INDICATORS_OFFLINE, r.verdict)
        assertTrue(r.officialMatch)
        assertEquals("pos", r.brand?.id)
    }

    @Test fun unrelatedCleanSite() {
        val r = li.inspect("https://www.wikipedia.org/wiki/Malaysia")
        assertEquals(LinkVerdict.NO_SUSPICIOUS_INDICATORS_OFFLINE, r.verdict)
        assertNull(r.brand)
    }

    @Test fun cyrillicLookalike() {
        val r = li.inspect("https://mаybank2u.com.my/")
        assertEquals(LinkVerdict.SUSPICIOUS_LINK, r.verdict)
        assertTrue(r.reasons.toString(), LinkReason.LOOKALIKE_CHARACTERS in r.reasons)
        assertTrue(LinkReason.PUNYCODE in r.reasons)
        assertTrue(r.asciiHost!!.startsWith("xn--"))
        assertEquals("mаybank2u.com.my", r.unicodeHost)
    }

    @Test fun rnLookalike() {
        val r = li.inspect("https://rnaybank2u.com/")
        assertTrue(r.reasons.toString(), LinkReason.LOOKALIKE_CHARACTERS in r.reasons)
        assertEquals(LinkVerdict.SUSPICIOUS_LINK, r.verdict)
    }

    @Test fun credentialsInUrl() {
        val r = li.inspect("https://www.maybank2u.com.my@evil.example/login")
        assertTrue(LinkReason.EMBEDDED_CREDENTIALS in r.reasons)
        assertEquals("evil.example", r.asciiHost)
        assertEquals(LinkVerdict.SUSPICIOUS_LINK, r.verdict)
    }

    @Test fun shortenerUnknown() {
        val r = li.inspect("https://bit.ly/3Pk9xQ2")
        assertEquals(LinkVerdict.DESTINATION_UNKNOWN, r.verdict)
        assertEquals(listOf(LinkReason.SHORTENER), r.reasons)
    }

    @Test fun customSchemeUnsupported() {
        val r = li.inspect("intent://scan/#Intent;scheme=zxing;end")
        assertEquals(LinkVerdict.UNSUPPORTED, r.verdict)
        assertFalse(r.browserHandoffAllowed)
        assertFalse(li.inspect("javascript:alert(1)").browserHandoffAllowed)
    }

    @Test fun rawIp() {
        val r = li.inspect("http://185.12.33.4/bank")
        assertTrue(LinkReason.RAW_IP in r.reasons); assertTrue(LinkReason.PLAIN_HTTP in r.reasons)
        assertEquals(LinkVerdict.SUSPICIOUS_LINK, r.verdict)
    }

    @Test fun apkDownload() {
        assertTrue(LinkReason.APK_DOWNLOAD in li.inspect("https://cdn.example.net/files/PosLaju.apk").reasons)
    }

    @Test fun storedFormHasNoQueryOrToken() {
        assertEquals("https://x.com/…", li.inspect("https://user:pw@x.com/reset/abc123?token=zz#f").storedForm)
        assertEquals("https://x.com", li.inspect("https://x.com").storedForm)
    }

    @Test fun malformedHost() {
        assertEquals(LinkVerdict.UNSUPPORTED, li.inspect("https://exa mple.com/").verdict)
        assertEquals(LinkVerdict.UNSUPPORTED, li.inspect("https:///nohost").verdict)
    }

    @Test fun officialSubdomainOfBrand() {
        val r = li.inspect("https://accounts.google.com/signin")
        assertTrue(r.officialMatch)
        assertEquals(LinkVerdict.NO_SUSPICIOUS_INDICATORS_OFFLINE, r.verdict)
    }

    @Test fun checksRunListed() {
        assertTrue(li.inspect("https://a.com").checksRun.containsAll(listOf("real owner", "lookalike letters", "short link")))
    }

    @Test fun backslashEndsHostLikeBrowsers() {
        val r = li.inspect("https://evil.xyz\\@www.maybank2u.com.my/")
        assertEquals("evil.xyz", r.registrableDomain)
        assertFalse(r.officialMatch)
        assertEquals(LinkVerdict.SUSPICIOUS_LINK, r.verdict)
    }

    @Test fun numericHostsAreRawIp() {
        assertTrue(LinkReason.RAW_IP in li.inspect("https://3232235777/").reasons)
        assertTrue(LinkReason.RAW_IP in li.inspect("https://0x7f.1/").reasons)
        assertTrue(LinkReason.RAW_IP in li.inspect("https://127.1/").reasons)
    }

    @Test fun dotlessHostIsMalformed() = assertEquals(LinkVerdict.UNSUPPORTED, li.inspect("https://intranet/").verdict)
}
