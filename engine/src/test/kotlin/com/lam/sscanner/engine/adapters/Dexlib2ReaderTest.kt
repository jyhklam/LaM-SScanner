package com.lam.sscanner.engine.adapters

import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.immutable.ImmutableAnnotation
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef
import com.android.tools.smali.dexlib2.immutable.ImmutableDexFile
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodImplementation
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction11n
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction11x
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction21c
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction35c
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableStringReference
import com.android.tools.smali.dexlib2.writer.pool.DexPool
import com.lam.sscanner.engine.dex.DexClass
import com.lam.sscanner.engine.dex.MethodRef
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class Dexlib2ReaderTest {
    private fun method(cls: String, name: String, ret: String, insns: List<Instruction>, annotations: Set<ImmutableAnnotation> = emptySet()) =
        ImmutableMethod(cls, name, emptyList(), ret, AccessFlags.PUBLIC.value, annotations, emptySet(),
            ImmutableMethodImplementation(4, insns, emptyList(), emptyList()))

    @Test fun readsInvokesStringsAndLiteralReturn() {
        val cls = "Lcom/example/app/Main;"
        val invoke = ImmutableInstruction35c(Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0,
            ImmutableMethodReference("Ldalvik/system/DexClassLoader;", "load", emptyList(), "V"))
        val m1 = method(cls, "run", "V", listOf(
            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("https://evil.example/x")),
            invoke,
            ImmutableInstruction11n(Opcode.CONST_4, 0, 2),
            com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction10x(Opcode.RETURN_VOID),
        ), setOf(ImmutableAnnotation(AnnotationVisibilityRuntime, "Landroid/webkit/JavascriptInterface;", emptySet())))
        val m2 = method(cls, "verify", "Z", listOf(ImmutableInstruction11n(Opcode.CONST_4, 1, 1), ImmutableInstruction11x(Opcode.RETURN, 1)))
        val def = ImmutableClassDef(cls, AccessFlags.PUBLIC.value, "Ljava/lang/Object;", listOf("Ljavax/net/ssl/HostnameVerifier;"),
            null, emptyList(), emptyList(), listOf(m1, m2))
        val f = File.createTempFile("am-dex", ".dex")
        DexPool.writeTo(f.path, ImmutableDexFile(Opcodes.getDefault(), listOf(def)))
        val seen = mutableListOf<DexClass>()
        Dexlib2Reader().read(f.readBytes()) { seen += it }
        f.delete()
        val c = seen.single()
        assertEquals(cls, c.name)
        assertEquals(listOf("Ljavax/net/ssl/HostnameVerifier;"), c.interfaces)
        val run = c.methods.first { it.name == "run" }
        assertTrue(MethodRef("Ldalvik/system/DexClassLoader;", "load") in run.invokes)
        assertTrue("https://evil.example/x" in run.strings)
        assertTrue(2 in run.intConsts)
        assertTrue("Landroid/webkit/JavascriptInterface;" in run.annotations)
        assertTrue(c.methods.first { it.name == "verify" }.returnsConstTrue)
    }

    private companion object { const val AnnotationVisibilityRuntime = 1 }
}
