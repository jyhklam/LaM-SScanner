package com.lam.sscanner.engine.identity

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class BrandCatalogTest {
    private val cat = BrandCatalog.fromResources()
    private fun brand(label: String?, pkg: String? = "com.example.app", file: String? = null) = cat.claim(label, pkg, file)?.brand?.id

    @Test fun everyLinkBrandIsListed() {
        assertEquals(28, cat.brands.size)
        assertEquals(setOf("com.maybank2u.life"), cat.brands.first { it.id == "maybank" }.appPackages)
    }

    @Test fun labelClaims() {
        assertEquals("maybank", brand("Maybank2u"))
        assertEquals("name", cat.claim("Maybank2u", "com.example.app", null)!!.via)
        assertEquals("cimb", brand("CIMB OCTO"))
        assertEquals("tng", brand("Touch 'n Go eWallet"))
        assertEquals("publicbank", brand("Public Bank PB engage"))
        assertEquals("hongleong", brand("HLB Connect"))
        assertEquals("jnt", brand("J&T Express"))
        assertEquals("grab", brand("Grab"))
        assertEquals("boost", brand("Boost App"))
        assertEquals("rhb", brand("RHB Mobile Banking"))
        assertEquals("pos", brand("Pos Laju"))
    }

    @Test fun confusableLabel() {
        assertEquals("maybank", brand("Mаybank")) // Cyrillic а
        assertEquals("maybank", brand("MAYBANK 2U"))
    }

    @Test fun packageClaims() {
        val c = cat.claim(null, "com.fake.maybank.update", null)!!
        assertEquals("maybank" to "package", c.brand.id to c.via)
        assertEquals("google", brand(null, "com.google.android.gm"))
        assertEquals("whatsapp", brand(null, "com.whatsapp"))
        assertEquals("whatsapp", brand(null, "com.whatsapp.w4b"))
        assertNull(brand(null, "com.whatsappx.tool"))
        assertNull(brand(null, "com.googlex.tool"))
    }

    @Test fun ordinaryWordsDontClaim() {
        for (l in listOf("RAM Boost", "Semak Hasil", "POS Kasir", "Grab Kit Wallpapers", "Gmail", "Spx Calculator", "Bistro", "Microsoft Word helper"))
            assertNull(l, brand(l))
        assertNull(brand(null, "com.pos.kasir"))
        assertNull(brand(null, "com.ramboost.cleaner"))
    }

    @Test fun everydayMalaysianAppsDontClaim() {
        for (l in listOf("Kod Pos Malaysia", "Semak Kod Pos Malaysia", "Ujian KPP JPJ", "Kalkulator Cukai LHDN", "PCB Calculator LHDN",
            "Kalkulator KWSP", "Semak Saman PDRM", "Speed Boost App", "RAM Boost App", "Boost", "MyTaxi Driver"))
            assertNull(l, brand(l))
    }

    @Test fun longNamesAreWeakClaims() {
        val weak = cat.claim("JPJ Theory Test Quiz", "com.example.quiz", null)!!
        assertEquals("jpj", weak.brand.id)
        assertTrue(!weak.strong)
        assertTrue(cat.claim("Maybank2u", "com.example.app", null)!!.strong)
        assertTrue(cat.claim("Touch 'n Go eWallet", "com.example.app", null)!!.strong)
        assertTrue(cat.claim(null, "com.fake.maybank.update", null)!!.strong)
    }

    @Test fun shortKeywordsWholeWordOnly() {
        assertNull(brand("Rhbx Tools"))
        assertNull(brand("Pdrmax"))
        assertEquals("rhb", brand("RHB Mobile"))
        assertNull(brand(null, "com.rhbx.tools"))
        assertEquals("rhb", brand(null, "my.com.rhb.mobile"))
    }

    @Test fun fileNameOnlyStrengthens() {
        assertNull(brand(null, "com.abc.app", "Maybank2u.apk"))
        val c = cat.claim("Maybank2u", "com.abc.app", "Maybank2u.apk")!!
        assertTrue(c.fileNameAgrees)
        assertTrue(!cat.claim("Maybank2u", "com.abc.app", "update.apk")!!.fileNameAgrees)
    }

    @Test fun labelBeatsPackage() {
        val c = cat.claim("CIMB OCTO", "com.maybank.fake", null)!!
        assertEquals("cimb" to "name", c.brand.id to c.via)
    }
}
