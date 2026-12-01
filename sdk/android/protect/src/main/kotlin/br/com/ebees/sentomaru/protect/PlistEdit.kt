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
    }
}
