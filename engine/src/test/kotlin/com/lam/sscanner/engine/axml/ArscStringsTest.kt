package com.lam.sscanner.engine.axml

import com.lam.sscanner.engine.testkit.ArscBuilder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Random

class ArscStringsTest {
    private val id = 0x7f0b0001

    @Test fun resolvesDefaultConfig() {
        assertEquals(ArscLookup.Found("Maybank2u"), ArscStrings.resolve(ArscBuilder().string(id, "Maybank2u").build(), id))
    }

    @Test fun resolvesUtf16Pool() {
        assertEquals(ArscLookup.Found("Touch 'n Go"), ArscStrings.resolve(ArscBuilder(utf16 = true).string(id, "Touch 'n Go").build(), id))
    }

    @Test fun prefersDefaultOverOtherLanguages() {
        val arsc = ArscBuilder().string(id, "MAE Malay", "ms").string(id, "MAE").build()
        assertEquals(ArscLookup.Found("MAE"), ArscStrings.resolve(arsc, id))
    }

    @Test fun fallsBackToEnglishThenAny() {
        assertEquals(ArscLookup.Found("CIMB"), ArscStrings.resolve(ArscBuilder().string(id, "CIMB ms", "ms").string(id, "CIMB", "en").build(), id))
        assertEquals(ArscLookup.Found("银行"), ArscStrings.resolve(ArscBuilder().string(id, "银行", "zh").build(), id))
    }

    @Test fun followsReference() {
        val arsc = ArscBuilder().ref(id, 0x7f0b0002).string(0x7f0b0002, "RHB Mobile").build()
        assertEquals(ArscLookup.Found("RHB Mobile"), ArscStrings.resolve(arsc, id))
    }

    @Test fun missingIdIsNotFound() {
        val arsc = ArscBuilder().string(id, "Maybank2u").build()
        assertTrue(ArscStrings.resolve(arsc, 0x7f0b0009) is ArscLookup.NotFound)
        assertTrue(ArscStrings.resolve(arsc, 0x7f0c0001) is ArscLookup.NotFound)
        assertTrue(ArscStrings.resolve(arsc, 0x010b0001) is ArscLookup.NotFound)
    }

    @Test fun truncatedOrGarbageIsNotFound() {
        val arsc = ArscBuilder().string(id, "Maybank2u").build()
        for (n in arsc.indices step 7) assertTrue(ArscStrings.resolve(arsc.copyOf(n), id) is ArscLookup.NotFound)
        val rnd = Random(42)
        repeat(200) {
            val junk = ByteArray(1024).also(rnd::nextBytes)
            assertTrue(ArscStrings.resolve(junk, id) is ArscLookup.NotFound)
            val flipped = arsc.copyOf().also { a -> a[rnd.nextInt(a.size)] = rnd.nextInt().toByte() }
            ArscStrings.resolve(flipped, id) // must not throw
        }
    }

    @Test fun referenceLoopStops() {
        val arsc = ArscBuilder().ref(id, 0x7f0b0002).ref(0x7f0b0002, id).build()
        assertTrue(ArscStrings.resolve(arsc, id) is ArscLookup.NotFound)
    }

    @Test fun readsModernAapt2Layouts() {
        for (layout in ArscBuilder.Layout.values()) {
            val arsc = ArscBuilder(layout = layout).string(0x7f0b0003, "CIMB OCTO", "ms").string(0x7f0b0003, "CIMB OCTO EN", "en")
                .string(0x7f0b0001, "Other").build()
            assertEquals(layout.name, ArscLookup.Found("CIMB OCTO EN"), ArscStrings.resolve(arsc, 0x7f0b0003))
            assertTrue(layout.name, ArscStrings.resolve(arsc, 0x7f0b0002) is ArscLookup.NotFound)
        }
    }

    @Test fun hostileEntryCountIsMalformedNotSlow() {
        for (layout in listOf(ArscBuilder.Layout.SPARSE, ArscBuilder.Layout.DENSE, ArscBuilder.Layout.OFFSET16)) {
            val b = ArscBuilder(layout = layout).string(id, "Maybank2u"); b.forcedCount = Int.MAX_VALUE / 8
            val t0 = System.nanoTime()
            assertTrue(layout.name, ArscStrings.resolve(b.build(), id) is ArscLookup.NotFound)
            assertTrue(layout.name, System.nanoTime() - t0 < 1_000_000_000L)
        }
    }
}
