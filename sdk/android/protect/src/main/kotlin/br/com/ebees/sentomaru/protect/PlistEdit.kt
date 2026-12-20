package br.com.ebees.sentomaru.protect

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer

/**
 * Adds one top-level key (an array of strings) to an `Info.plist`, XML or binary, without touching anything else
 * (F5 N1). An XML plist gets one text block before the closing tag of its top dictionary, so every other byte stays;
 * a binary plist (`bplist00`) is extended by appending new objects and a new top dictionary and rewriting the offset
 * table, so every existing object stays as it was (the old top dictionary is left behind, unreferenced). The result is
 * re-read and compared with the input before it is returned: any difference besides the new key is `control-failed`.
 * The key must not exist yet (`app-incompatible`): the CLI never overwrites an app's own setting.
 */
object PlistEdit {
    class Edited(val bytes: ByteArray, val format: String)

    fun addStringList(plist: ByteArray, key: String, values: List<String>): Edited {
        require(values.isNotEmpty())
        val before = IpaReader.parsePlist(plist.inputStream())
        if (before.containsKey(key)) throw ProtectException(ErrorCode.APP_INCOMPATIBLE, "the app already declares $key")
        val binary = plist.size > 8 && String(plist, 0, 8, Charsets.ISO_8859_1) == "bplist00"
        val bytes = if (binary) Binary.add(plist, key, values) else xml(plist, key, values)
        val after = try { IpaReader.parsePlist(bytes.inputStream()) } catch (e: ProtectException) {
            throw ProtectException(ErrorCode.CONTROL_FAILED, "the edited Info.plist does not read back")
        }
        if (after.keys != before.keys + key || before.any { (k, v) -> after[k] != v } || after[key] != values)
            throw ProtectException(ErrorCode.CONTROL_FAILED, "the edited Info.plist differs from the input beyond the new key")
        return Edited(bytes, if (binary) "binary" else "xml")
    }

    /**
     * #816 Fatia 7A: writes `NSAppTransportSecurity > NSPinnedDomains` (XML or `bplist00`), preserving any existing
     * keys inside `NSAppTransportSecurity` and refusing (`APP_INCOMPATIBLE`) if `NSPinnedDomains` is already declared.
     */
    fun addPinnedDomains(plist: ByteArray, domains: List<PinnedDomain>): Edited {
        require(domains.isNotEmpty())
        val before = IpaReader.parsePlist(plist.inputStream())
        val existingAts = before["NSAppTransportSecurity"]
        if (existingAts != null) {
            if (existingAts !is Map<*, *>) throw ProtectException(ErrorCode.APP_INCOMPATIBLE, "NSAppTransportSecurity is not a dictionary")
            if (existingAts.containsKey("NSPinnedDomains")) throw ProtectException(ErrorCode.APP_INCOMPATIBLE, "the app already declares NSPinnedDomains")
        }
        val pinnedMap = linkedMapOf<String, Any>()
        for (d in domains) {
            val identities = (d.pins + d.backupPins).map { pin ->
                linkedMapOf<String, Any>("SPKI-SHA256-BASE64" to pin.removePrefix("sha256/"))
            }
            pinnedMap[d.host] = linkedMapOf<String, Any>(
                "NSIncludesSubdomains" to d.includeSubdomains,
                "NSPinnedLeafIdentities" to identities
            )
        }
        val binary = plist.size > 8 && String(plist, 0, 8, Charsets.ISO_8859_1) == "bplist00"
        val bytes = if (binary) Binary.addPinnedDomains(plist, pinnedMap) else xmlPinnedDomains(plist, pinnedMap, existingAts != null)
        val after = try { IpaReader.parsePlist(bytes.inputStream()) } catch (e: ProtectException) {
            throw ProtectException(ErrorCode.CONTROL_FAILED, "the edited Info.plist does not read back")
        }
        val atsAfter = after["NSAppTransportSecurity"] as? Map<*, *>
            ?: throw ProtectException(ErrorCode.CONTROL_FAILED, "NSAppTransportSecurity missing after edit")
        if (atsAfter["NSPinnedDomains"] != pinnedMap)
            throw ProtectException(ErrorCode.CONTROL_FAILED, "NSPinnedDomains differs after round-trip")
        if (existingAts is Map<*, *> && existingAts.any { (k, v) -> atsAfter[k] != v })
            throw ProtectException(ErrorCode.CONTROL_FAILED, "existing NSAppTransportSecurity entries changed")
        return Edited(bytes, if (binary) "binary" else "xml")
    }

    private fun xmlPinnedDomains(plist: ByteArray, pinnedMap: Map<String, Any>, hasAts: Boolean): ByteArray {
        val text = String(plist, Charsets.UTF_8)
        if (!text.toByteArray(Charsets.UTF_8).contentEquals(plist)) throw ProtectException(ErrorCode.APP_INCOMPATIBLE, "Info.plist is not UTF-8")
        fun renderValue(v: Any, indent: String): String = when (v) {
            is String -> "$indent<string>${escape(v)}</string>\n"
            is Boolean -> "$indent<${if (v) "true" else "false"}/>\n"
            is List<*> -> buildString {
                append("$indent<array>\n")
                for (item in v) append(renderValue(item!!, "$indent\t"))
                append("$indent</array>\n")
            }
            is Map<*, *> -> buildString {
                append("$indent<dict>\n")
                for ((k, valItem) in v) {
                    append("$indent\t<key>${escape(k.toString())}</key>\n")
                    append(renderValue(valItem!!, "$indent\t"))
                }
                append("$indent</dict>\n")
            }
            else -> throw ProtectException(ErrorCode.CONTROL_FAILED, "unsupported plist value type")
        }
        if (hasAts) {
            val atsKey = text.indexOf("<key>NSAppTransportSecurity</key>")
            if (atsKey < 0) throw ProtectException(ErrorCode.APP_INCOMPATIBLE, "NSAppTransportSecurity key not found in XML")
            val dictStart = text.indexOf("<dict>", atsKey)
            if (dictStart < 0) throw ProtectException(ErrorCode.APP_INCOMPATIBLE, "NSAppTransportSecurity dict not found")
            var depth = 0
            var pos = dictStart
            var closeAt = -1
            while (pos < text.length) {
                val nextOpen = text.indexOf("<dict>", pos)
                val nextClose = text.indexOf("</dict>", pos)
                if (nextClose < 0) break
                if (nextOpen in 0 until nextClose) {
                    depth++
                    pos = nextOpen + 6
                } else {
                    depth--
                    if (depth == 0) { closeAt = nextClose; break }
                    pos = nextClose + 7
                }
            }
            if (closeAt < 0) throw ProtectException(ErrorCode.APP_INCOMPATIBLE, "NSAppTransportSecurity dict unclosed")
            val block = "\t\t<key>NSPinnedDomains</key>\n" + renderValue(pinnedMap, "\t\t")
            val lineStart = text.lastIndexOf('\n', closeAt - 1) + 1
            val insertAt = if (text.substring(lineStart, closeAt).isBlank()) lineStart else closeAt
            return (text.substring(0, insertAt) + (if (insertAt == closeAt) "\n" else "") + block + text.substring(insertAt)).toByteArray(Charsets.UTF_8)
        }
        val end = text.lastIndexOf("</plist>")
        val at = if (end < 0) -1 else text.lastIndexOf("</dict>", end)
        if (at < 0) throw ProtectException(ErrorCode.APP_INCOMPATIBLE, "Info.plist has no top dictionary to extend")
        val block = buildString {
            append("\t<key>NSAppTransportSecurity</key>\n\t<dict>\n")
            append("\t\t<key>NSPinnedDomains</key>\n")
            append(renderValue(pinnedMap, "\t\t"))
            append("\t</dict>\n")
        }
        val lineStart = text.lastIndexOf('\n', at - 1) + 1
        val insertAt = if (text.substring(lineStart, at).isBlank()) lineStart else at
        return (text.substring(0, insertAt) + (if (insertAt == at) "\n" else "") + block + text.substring(insertAt)).toByteArray(Charsets.UTF_8)
    }

    private fun escape(s: String) = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    private fun xml(plist: ByteArray, key: String, values: List<String>): ByteArray {
        val text = String(plist, Charsets.UTF_8)
        // Only UTF-8 text round-trips through a String unchanged: anything else is refused instead of guessed.
        if (!text.toByteArray(Charsets.UTF_8).contentEquals(plist)) throw ProtectException(ErrorCode.APP_INCOMPATIBLE, "Info.plist is not UTF-8")
        val end = text.lastIndexOf("</plist>")
        val at = if (end < 0) -1 else text.lastIndexOf("</dict>", end)
        if (at < 0) throw ProtectException(ErrorCode.APP_INCOMPATIBLE, "Info.plist has no top dictionary to extend")
        val block = buildString {
            append("\t<key>").append(escape(key)).append("</key>\n\t<array>\n")
            for (v in values) append("\t\t<string>").append(escape(v)).append("</string>\n")
            append("\t</array>\n")
        }
        // Insert at the start of the closing tag's line when it has only indentation before it, else right before the tag.
        val lineStart = text.lastIndexOf('\n', at - 1) + 1
        val insertAt = if (text.substring(lineStart, at).isBlank()) lineStart else at
        return (text.substring(0, insertAt) + (if (insertAt == at) "\n" else "") + block + text.substring(insertAt)).toByteArray(Charsets.UTF_8)
    }

    private object Binary {
        fun add(b: ByteArray, key: String, values: List<String>): ByteArray {
            if (b.size < 40) throw ProtectException(ErrorCode.INPUT_FORMAT, "truncated binary plist")
            val t = b.size - 32
            val buf = ByteBuffer.wrap(b)
            val offsetSize = b[t + 6].toInt() and 0xFF
            val refSize = b[t + 7].toInt() and 0xFF
            val count = buf.getLong(t + 8)
            val top = buf.getLong(t + 16)
            val table = buf.getLong(t + 24)
            if (offsetSize !in 1..8 || refSize !in 1..8 || count <= 0 || count > b.size || top !in 0 until count ||
                table < 8 || table + count * offsetSize > t) throw ProtectException(ErrorCode.INPUT_FORMAT, "malformed binary plist")
            fun uint(at: Long, size: Int): Long {
                if (at < 0 || at + size > b.size) throw ProtectException(ErrorCode.INPUT_FORMAT, "malformed binary plist")
                var v = 0L
                for (i in 0 until size) v = (v shl 8) or (b[(at + i).toInt()].toLong() and 0xFF)
                return v
            }
            val offsets = LongArray(count.toInt()) { uint(table + it.toLong() * offsetSize, offsetSize) }
            // The old top dictionary: its key and value references are carried over to the new one.
            var p = offsets[top.toInt()]
            val marker = uint(p, 1).toInt()
            p += 1
            if (marker shr 4 != 0xD) throw ProtectException(ErrorCode.APP_INCOMPATIBLE, "Info.plist top object is not a dictionary")
            var len = (marker and 0xF).toLong()
            if (len == 0xFL) {
                val m = uint(p, 1).toInt()
                if (m shr 4 != 1) throw ProtectException(ErrorCode.INPUT_FORMAT, "malformed binary plist")
                val size = 1 shl (m and 0xF)
                len = uint(p + 1, size)
                p += 1 + size
            }
            if (len < 0 || p + len * refSize * 2 > table) throw ProtectException(ErrorCode.INPUT_FORMAT, "malformed binary plist")
            val oldRefs = LongArray((len * 2).toInt()) { uint(p + it.toLong() * refSize, refSize) }

            val n = values.size
            val firstNew = count
            val keyIndex = firstNew
            val stringIndex = { i: Int -> firstNew + 1 + i }
            val arrayIndex = firstNew + 1 + n
            val rootIndex = firstNew + 2 + n
            val newCount = firstNew + 3 + n
            if (refSize < 8 && newCount > (1L shl (8 * refSize))) throw ProtectException(ErrorCode.APP_INCOMPATIBLE, "Info.plist has too many objects to extend in place")
            fun ref(v: Long, out: ByteArrayOutputStream) { for (i in refSize - 1 downTo 0) out.write(((v shr (8 * i)) and 0xFF).toInt()) }
            fun header(kind: Int, size: Int, out: ByteArrayOutputStream) {
                if (size < 15) { out.write((kind shl 4) or size); return }
                out.write((kind shl 4) or 0xF)
                when {
                    size < 0x100 -> { out.write(0x10); out.write(size) }
                    size < 0x10000 -> { out.write(0x11); out.write(size shr 8); out.write(size and 0xFF) }
                    else -> { out.write(0x12); for (i in 3 downTo 0) out.write((size shr (8 * i)) and 0xFF) }
                }
            }
            fun string(s: String, out: ByteArrayOutputStream) {
                if (s.all { it.code < 0x80 }) { header(0x5, s.length, out); out.write(s.toByteArray(Charsets.US_ASCII)) }
                else { header(0x6, s.length, out); out.write(s.toByteArray(Charsets.UTF_16BE)) }
            }
            val objects = ArrayList<ByteArray>()
            fun obj(f: (ByteArrayOutputStream) -> Unit) { objects.add(ByteArrayOutputStream().also(f).toByteArray()) }
            obj { string(key, it) }
            for (v in values) obj { string(v, it) }
            obj { o -> header(0xA, n, o); for (i in 0 until n) ref(stringIndex(i), o) }
            obj { o ->
                header(0xD, (len + 1).toInt(), o)
                for (i in 0 until len.toInt()) ref(oldRefs[i], o)
                ref(keyIndex, o)
                for (i in 0 until len.toInt()) ref(oldRefs[len.toInt() + i], o)
                ref(arrayIndex, o)
            }
            val out = ByteArrayOutputStream()
            out.write(b, 0, table.toInt()) // every old object, unchanged
            val newOffsets = ArrayList<Long>()
            for (o in objects) { newOffsets.add(out.size().toLong()); out.write(o) }
            val newTable = out.size().toLong()
            var newOffsetSize = offsetSize
            while (newOffsetSize < 8 && newTable >= (1L shl (8 * newOffsetSize))) newOffsetSize++
            for (off in offsets + newOffsets) for (i in newOffsetSize - 1 downTo 0) out.write(((off shr (8 * i)) and 0xFF).toInt())
            out.write(b, t, 6) // unused bytes and the sort version, as they were
            out.write(newOffsetSize); out.write(refSize)
            for (v in longArrayOf(newCount, rootIndex, newTable)) for (i in 7 downTo 0) out.write(((v shr (8 * i)) and 0xFF).toInt())
            return out.toByteArray()
        }

        fun addPinnedDomains(b: ByteArray, pinnedMap: Map<String, Any>): ByteArray {
            if (b.size < 40) throw ProtectException(ErrorCode.INPUT_FORMAT, "truncated binary plist")
            val t = b.size - 32
            val buf = ByteBuffer.wrap(b)
            val offsetSize = b[t + 6].toInt() and 0xFF
            val refSize = b[t + 7].toInt() and 0xFF
            val count = buf.getLong(t + 8)
            val top = buf.getLong(t + 16)
            val table = buf.getLong(t + 24)
            if (offsetSize !in 1..8 || refSize !in 1..8 || count <= 0 || count > b.size || top !in 0 until count ||
                table < 8 || table + count * offsetSize > t) throw ProtectException(ErrorCode.INPUT_FORMAT, "malformed binary plist")
            fun uint(at: Long, size: Int): Long {
                if (at < 0 || at + size > b.size) throw ProtectException(ErrorCode.INPUT_FORMAT, "malformed binary plist")
                var v = 0L
                for (i in 0 until size) v = (v shl 8) or (b[(at + i).toLong().toInt()].toLong() and 0xFF)
                return v
            }
            val offsets = LongArray(count.toInt()) { uint(table + it.toLong() * offsetSize, offsetSize) }
            fun readDictRefs(objIndex: Int): Pair<LongArray, LongArray> {
                var p = offsets[objIndex]
                val marker = uint(p, 1).toInt(); p += 1
                if (marker shr 4 != 0xD) throw ProtectException(ErrorCode.APP_INCOMPATIBLE, "expected binary plist dictionary")
                var len = (marker and 0xF).toLong()
                if (len == 0xFL) {
                    val m = uint(p, 1).toInt()
                    if (m shr 4 != 1) throw ProtectException(ErrorCode.INPUT_FORMAT, "malformed binary plist")
                    val size = 1 shl (m and 0xF); len = uint(p + 1, size); p += 1 + size
                }
                if (len < 0 || p + len * refSize * 2 > table) throw ProtectException(ErrorCode.INPUT_FORMAT, "malformed binary plist")
                val keys = LongArray(len.toInt()) { uint(p + it.toLong() * refSize, refSize) }
                val vals = LongArray(len.toInt()) { uint(p + (len + it).toLong() * refSize, refSize) }
                return keys to vals
            }
            fun readAsciiString(objIndex: Int): String? {
                var p = offsets[objIndex]
                val marker = uint(p, 1).toInt(); p += 1
                if (marker shr 4 != 0x5) return null
                var len = (marker and 0xF).toLong()
                if (len == 0xFL) {
                    val m = uint(p, 1).toInt()
                    if (m shr 4 != 1) return null
                    val size = 1 shl (m and 0xF); len = uint(p + 1, size); p += 1 + size
                }
                if (p + len > table) return null
                return String(b, p.toInt(), len.toInt(), Charsets.US_ASCII)
            }

            val (rootKeys, rootVals) = readDictRefs(top.toInt())
            val existingAtsPos = rootKeys.indexOfFirst { readAsciiString(it.toInt()) == "NSAppTransportSecurity" }

            fun ref(v: Long, out: ByteArrayOutputStream) { for (i in refSize - 1 downTo 0) out.write(((v shr (8 * i)) and 0xFF).toInt()) }
            fun header(kind: Int, size: Int, out: ByteArrayOutputStream) {
                if (size < 15) { out.write((kind shl 4) or size); return }
                out.write((kind shl 4) or 0xF)
                when {
                    size < 0x100 -> { out.write(0x10); out.write(size) }
                    size < 0x10000 -> { out.write(0x11); out.write(size shr 8); out.write(size and 0xFF) }
                    else -> { out.write(0x12); for (i in 3 downTo 0) out.write((size shr (8 * i)) and 0xFF) }
                }
            }
            fun string(s: String, out: ByteArrayOutputStream) {
                if (s.all { it.code < 0x80 }) { header(0x5, s.length, out); out.write(s.toByteArray(Charsets.US_ASCII)) }
                else { header(0x6, s.length, out); out.write(s.toByteArray(Charsets.UTF_16BE)) }
            }

            val objects = ArrayList<ByteArray>()
            fun emit(f: (ByteArrayOutputStream) -> Unit): Long {
                val idx = count + objects.size
                objects.add(ByteArrayOutputStream().also(f).toByteArray())
                return idx
            }
            fun emitValue(v: Any): Long = when (v) {
                is String -> emit { string(v, it) }
                is Boolean -> emit { it.write(if (v) 0x09 else 0x08) }
                is List<*> -> {
                    val elemRefs = v.map { emitValue(it!!) }
                    emit { o -> header(0xA, elemRefs.size, o); for (r in elemRefs) ref(r, o) }
                }
                is Map<*, *> -> {
                    val kRefs = v.keys.map { emit { o -> string(it.toString(), o) } }
                    val vRefs = v.values.map { emitValue(it!!) }
                    emit { o ->
                        header(0xD, kRefs.size, o)
                        for (r in kRefs) ref(r, o)
                        for (r in vRefs) ref(r, o)
                    }
                }
                else -> throw ProtectException(ErrorCode.CONTROL_FAILED, "unsupported binary plist value")
            }

            val pinnedKeyRef = emit { string("NSPinnedDomains", it) }
            val pinnedValRef = emitValue(pinnedMap)
            val rootIndex: Long
            if (existingAtsPos >= 0) {
                val (atsKeys, atsVals) = readDictRefs(rootVals[existingAtsPos].toInt())
                val newAtsRef = emit { o ->
                    header(0xD, atsKeys.size + 1, o)
                    for (r in atsKeys) ref(r, o); ref(pinnedKeyRef, o)
                    for (r in atsVals) ref(r, o); ref(pinnedValRef, o)
                }
                val newRootVals = rootVals.copyOf().also { it[existingAtsPos] = newAtsRef }
                rootIndex = emit { o ->
                    header(0xD, rootKeys.size, o)
                    for (r in rootKeys) ref(r, o)
                    for (r in newRootVals) ref(r, o)
                }
            } else {
                val atsKeyRef = emit { string("NSAppTransportSecurity", it) }
                val newAtsRef = emit { o ->
                    header(0xD, 1, o); ref(pinnedKeyRef, o); ref(pinnedValRef, o)
                }
                rootIndex = emit { o ->
                    header(0xD, rootKeys.size + 1, o)
                    for (r in rootKeys) ref(r, o); ref(atsKeyRef, o)
                    for (r in rootVals) ref(r, o); ref(newAtsRef, o)
                }
            }

            val newCount = count + objects.size
            if (refSize < 8 && newCount > (1L shl (8 * refSize))) throw ProtectException(ErrorCode.APP_INCOMPATIBLE, "Info.plist has too many objects to extend in place")
            val out = ByteArrayOutputStream()
            out.write(b, 0, table.toInt())
            val newOffsets = ArrayList<Long>()
            for (o in objects) { newOffsets.add(out.size().toLong()); out.write(o) }
            val newTable = out.size().toLong()
            var newOffsetSize = offsetSize
            while (newOffsetSize < 8 && newTable >= (1L shl (8 * newOffsetSize))) newOffsetSize++
            for (off in offsets + newOffsets) for (i in newOffsetSize - 1 downTo 0) out.write(((off shr (8 * i)) and 0xFF).toInt())
            out.write(b, t, 6)
            out.write(newOffsetSize); out.write(refSize)
            for (v in longArrayOf(newCount, rootIndex, newTable)) for (i in 7 downTo 0) out.write(((v shr (8 * i)) and 0xFF).toInt())
            return out.toByteArray()
        }
    }
}
