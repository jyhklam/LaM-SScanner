package com.lam.sscanner.engine.adapters

import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.NarrowLiteralInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import com.android.tools.smali.dexlib2.iface.reference.TypeReference
import com.lam.sscanner.engine.dex.DexClass
import com.lam.sscanner.engine.dex.DexMethod
import com.lam.sscanner.engine.dex.DexReader
import com.lam.sscanner.engine.dex.MethodRef

/** dexlib2-backed reader: walks one DEX image and summarises each class's methods. */
class Dexlib2Reader : DexReader {
    override fun read(dexBytes: ByteArray, visit: (DexClass) -> Unit) {
        // pick the opcode table from the DEX header version (e.g. "dex\n039\u0000") so newer instructions decode correctly
        val version = runCatching { String(dexBytes, 4, 3, Charsets.US_ASCII).toInt() }.getOrDefault(35)
        val dex = DexBackedDexFile(Opcodes.forDexVersion(version), dexBytes)
        for (cls in dex.classes) {
            val methods = cls.methods.map { m ->
                val invokes = ArrayList<MethodRef>()
                val strings = ArrayList<String>()
                val ints = HashSet<Int>()
                val types = HashSet<String>()
                val insns: List<Instruction> = m.implementation?.instructions?.toList().orEmpty()
                for (i in insns) {
                    if (i is ReferenceInstruction) {
                        when (val ref = i.reference) {
                            is MethodReference -> invokes += MethodRef(ref.definingClass, ref.name)
                            is StringReference -> strings += ref.string
                            is TypeReference -> if (i.opcode == Opcode.CONST_CLASS || i.opcode == Opcode.NEW_INSTANCE) types += ref.type
                        }
                    }
                    if (i is NarrowLiteralInstruction) ints += i.narrowLiteral
                }
                DexMethod(
                    name = m.name,
                    annotations = m.annotations.map { it.type }.toSet(),
                    invokes = invokes,
                    strings = strings,
                    intConsts = ints,
                    instructionCount = insns.size,
                    returnsConstTrue = returnsLiteralOne(insns),
                    types = types,
                )
            }
            visit(DexClass(cls.type, cls.superclass, cls.interfaces.toList(), methods))
        }
    }

    private fun returnsLiteralOne(insns: List<Instruction>): Boolean {
        val ret = insns.lastOrNull { it.opcode == Opcode.RETURN } as? OneRegisterInstruction ?: return false
        val idx = insns.indexOf(ret as Instruction)
        if (idx <= 0) return false
        val prev = insns[idx - 1]
        return prev is NarrowLiteralInstruction && prev is OneRegisterInstruction &&
            prev.registerA == ret.registerA && prev.narrowLiteral == 1
    }
}
