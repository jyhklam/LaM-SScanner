package com.lam.sscanner.engine.link

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class PublicSuffixListTest {
    private val psl = PublicSuffixList.fromResource()

    @Test fun simpleAndMultiLevel() {
        assertEquals("example.com", psl.registrableDomain("www.example.com"))
        assertEquals("bbc.co.uk", psl.registrableDomain("news.bbc.co.uk"))
        assertEquals("maybank2u.com.my", psl.registrableDomain("www.maybank2u.com.my"))
        assertEquals("verify-login.xyz", psl.registrableDomain("maybank2u.com.my-secure.verify-login.xyz"))
    }

    @Test fun wildcardAndException() {
        val small = PublicSuffixList("com\n*.ck\n!www.ck\n// ===BEGIN PRIVATE DOMAINS===\nblogspot.com\n")
        assertEquals("foo.bar.ck", small.registrableDomain("a.foo.bar.ck"))
        assertEquals("www.ck", small.registrableDomain("www.ck"))
        assertEquals("me.blogspot.com", small.registrableDomain("x.me.blogspot.com"))
    }

    @Test fun suffixAloneHasNoRegistrable() {
        assertNull(psl.registrableDomain("com.my"))
        assertNull(psl.registrableDomain("com"))
    }

    @Test fun unknownTldUsesDefaultRule() = assertEquals("example.zzzz", psl.registrableDomain("a.example.zzzz"))
}
