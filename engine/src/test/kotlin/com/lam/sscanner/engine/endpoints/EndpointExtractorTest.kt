package com.lam.sscanner.engine.endpoints

import com.lam.sscanner.engine.dex.StringHit
import com.lam.sscanner.engine.report.Origin
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class EndpointExtractorTest {
    // tiny stand-in for the PSL: last label must be a known TLD, registrable = last two labels
    private val fakePsl: (String) -> String? = { h ->
        val parts = h.split('.')
        if (parts.size >= 2 && parts.last() in setOf("com", "net", "xyz", "my", "io")) parts.takeLast(2).joinToString(".") else null
    }
    private fun hit(v: String, o: Origin = Origin.FIRST_PARTY) = StringHit(v, o)

    @Test fun extractsAndBucketsByOrigin() {
        val (set, _) = EndpointExtractor.extract(listOf(
            hit("https://api.example.com/v1/login"), hit("https://ads.tracker.net/x", Origin.THIRD_PARTY),
            hit("cdn.example.io", Origin.LIBRARY), hit("https://api.example.com/v2")), fakePsl)
        assertEquals(setOf("api.example.com"), set.firstParty.mapNotNull { it.host }.toSet())
        assertEquals(setOf("ads.tracker.net", "cdn.example.io"), set.thirdParty.mapNotNull { it.host }.toSet())
    }

    @Test fun telegramBotIsWebhook() {
        val (set, sig) = EndpointExtractor.extract(listOf(hit("https://api.telegram.org/bot123:ABC/sendMessage")), fakePsl)
        assertEquals(EndpointKind.WEBHOOK, set.all.single().kind)
        assertTrue(sig.any { it.id == "endpoint:webhook" })
    }

    @Test fun firebaseDbIsWebhook() {
        val (_, sig) = EndpointExtractor.extract(listOf(hit("https://evil-123.firebaseio.com")), fakePsl)
        assertTrue(sig.any { it.id == "endpoint:webhook" })
    }

    @Test fun rawPublicIpSignal() {
        val (set, sig) = EndpointExtractor.extract(listOf(hit("http://185.12.33.4:8080/up"), hit("45.9.1.2", Origin.NATIVE)), fakePsl)
        assertTrue(sig.any { it.id == "endpoint:raw_ip" })
        assertEquals(setOf("185.12.33.4", "45.9.1.2"), set.all.filter { it.kind == EndpointKind.IP || it.host?.first()?.isDigit() == true }.mapNotNull { it.host }.toSet())
    }

    @Test fun privateAndVersionIpsIgnored() {
        val (set, sig) = EndpointExtractor.extract(listOf(hit("v1.2.3.4"), hit("192.168.1.1"), hit("10.0.0.1"), hit("127.0.0.1"), hit("999.1.1.1")), fakePsl)
        assertTrue(set.all.isEmpty()); assertTrue(sig.isEmpty())
    }

    @Test fun schemaUrlsIgnored() {
        val (set, _) = EndpointExtractor.extract(listOf(hit("http://schemas.android.com/apk/res/android"), hit("http://www.w3.org/2000/svg")), fakePsl)
        assertTrue(set.all.isEmpty())
    }

    @Test fun packageNamesAreNotDomains() {
        val (set, _) = EndpointExtractor.extract(listOf(hit("com.example.app"), hit("io.sentry.android")), fakePsl)
        assertTrue(set.all.toString(), set.all.isEmpty())
    }

    @Test fun bareDomainsSkippedWithoutPsl() {
        val (set, _) = EndpointExtractor.extract(listOf(hit("cdn.example.io"), hit("https://a.example.com")), null)
        assertEquals(listOf("a.example.com"), set.all.mapNotNull { it.host })
    }

    @Test fun hostsFormat() {
        val (set, _) = EndpointExtractor.extract(listOf(hit("https://api.example.com/x"), hit("http://185.12.33.4/")), fakePsl)
        val txt = EndpointExtractor.hostsFile(set)
        assertTrue(txt.startsWith("# LaM-SScanner export"))
        assertTrue("0.0.0.0 api.example.com" in txt.lines())
        assertFalse("0.0.0.0 185.12.33.4" in txt.lines())
        assertTrue(txt.lines().any { it == "# 185.12.33.4" })
    }

    @Test fun bareIpWithoutSchemeIsListedButNotASignal() {
        // version numbers ("1.3.5.7", "2.0.0.8") and DNS server lists look like addresses
        val (set, sig) = EndpointExtractor.extract(listOf(hit("1.3.5.7"), hit("2.0.0.8"), hit("45.9.1.2", Origin.NATIVE)), fakePsl)
        assertTrue(sig.toString(), sig.none { it.id == "endpoint:raw_ip" })
        assertEquals(3, set.all.size)
    }

    @Test fun ipWithPortIsASignal() {
        val (_, sig) = EndpointExtractor.extract(listOf(hit("45.9.1.2:7777")), fakePsl)
        assertTrue(sig.any { it.id == "endpoint:raw_ip" })
    }

    @Test fun wellKnownPublicServersAreNotHidden() {
        val known = listOf("http://9.9.9.9", "https://8.8.8.8/dns-query", "http://1.1.1.1", "http://168.63.129.16/metadata", "208.67.222.222:53")
        val (_, sig) = EndpointExtractor.extract(known.map { hit(it) }, fakePsl)
        assertTrue(sig.toString(), sig.none { it.id == "endpoint:raw_ip" })
    }
}
