package com.lam.sscanner.engine.link

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class UrlExtractorTest {
    @Test fun extractorBounds() {
        assertTrue(UrlExtractor.extract("").isEmpty())
        assertTrue(UrlExtractor.extract("no links here, just text").isEmpty())
        val many = (1..50).joinToString(" ") { "https://site$it.com/" }
        assertEquals(20, UrlExtractor.extract(many).size)
        val long = "https://x.com/" + "a".repeat(10_000)
        assertEquals(1, UrlExtractor.extract(long).size)
        assertEquals(LinkVerdict.UNSUPPORTED, LinkInspector.fromResources().inspect(UrlExtractor.extract(long).single()).verdict)
    }

    @Test fun multipleUrlsInMessage() {
        val msg = "Your parcel is held: https://poslaju-track.top/pay?id=9 or call. Info at www.pos.com.my."
        assertEquals(listOf("https://poslaju-track.top/pay?id=9", "https://www.pos.com.my"), UrlExtractor.extract(msg))
    }

    @Test fun trailingPunctuationStripped() {
        assertEquals(listOf("https://a.com/x"), UrlExtractor.extract("(see https://a.com/x)."))
    }

    @Test fun customSchemesExtracted() {
        assertEquals(listOf("intent://scan/#Intent;scheme=zxing;end"), UrlExtractor.extract("open intent://scan/#Intent;scheme=zxing;end now"))
    }

    @Test fun bareWwwOfficialSiteIsNotFlagged() {
        val url = UrlExtractor.extract("Info at www.pos.com.my.").single()
        assertEquals(LinkVerdict.NO_SUSPICIOUS_INDICATORS_OFFLINE, LinkInspector.fromResources().inspect(url).verdict)
    }
}
