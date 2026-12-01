package br.com.ebees.sentomaru.protect

import java.io.File
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.channels.FileChannel
import java.util.zip.CRC32

/**
 * Writes the edited `.ipa` of the iOS post-build step (F5 N1, `--sign none`): the input zip copied entry by entry as
 * raw bytes (compressed data, times, Unix modes and symbolic-link attributes untouched), with one entry replaced (the
 * app's `Info.plist`) and the app's own `_CodeSignature/` left out, because the edit makes it stale and the owner of the
 * signing identity re-signs. Nothing is signed here and no certificate or profile is read. ZIP64 and multi-disk
 * archives are refused (`input-format`); the 512 MiB limit of the reader keeps real apps well inside the 32-bit fields.
 */
object IpaWriter {
    class Entry(val name: String, val central: ByteArray, val localOffset: Long) {
        val flags get() = u16(central, 8)
        val method get() = u16(central, 10)
        val compressedSize get() = u32(central, 20)
        val externalAttributes get() = u32(central, 38)
        val crc get() = u32(central, 16)
    }

    class Result(val removedCodeSignature: List<String>, val replacedBytes: Long)

    private fun u16(b: ByteArray, at: Int) = (b[at].toInt() and 0xFF) or ((b[at + 1].toInt() and 0xFF) shl 8)
    private fun u32(b: ByteArray, at: Int) = (u16(b, at).toLong()) or (u16(b, at + 2).toLong() shl 16)
    private fun put16(b: ByteArray, at: Int, v: Int) { b[at] = v.toByte(); b[at + 1] = (v shr 8).toByte() }
    private fun put32(b: ByteArray, at: Int, v: Long) { put16(b, at, (v and 0xFFFF).toInt()); put16(b, at + 2, ((v shr 16) and 0xFFFF).toInt()) }

    private fun bad(detail: String): Nothing = throw ProtectException(ErrorCode.INPUT_FORMAT, detail)

    /** The central directory of [file], in order; the record bytes are the original ones. */
    fun entries(file: File): List<Entry> = RandomAccessFile(file, "r").use { raf -> readEntries(raf).first }

    private fun readEntries(raf: RandomAccessFile): Pair<List<Entry>, ByteArray> {
        val size = raf.length()
        val tailLen = minOf(size, 65_557L).toInt()
        val tail = ByteArray(tailLen).also { raf.seek(size - tailLen); raf.readFully(it) }
        var eocd = -1
        for (i in tailLen - 22 downTo 0) if (u32(tail, i) == 0x06054b50L) { eocd = i; break }
        if (eocd < 0) bad("not a zip")
        val total = u16(tail, eocd + 10)
        val cdSize = u32(tail, eocd + 12)
        val cdOffset = u32(tail, eocd + 16)
        val commentLen = u16(tail, eocd + 20)
        if (u16(tail, eocd + 4) != 0 || u16(tail, eocd + 6) != 0 || total == 0xFFFF || cdOffset == 0xFFFFFFFFL || cdSize == 0xFFFFFFFFL)
            bad("zip64 or multi-disk archive")
        if (eocd + 22 + commentLen > tailLen || cdOffset + cdSize > size) bad("malformed zip")
        val cd = ByteArray(cdSize.toInt()).also { raf.seek(cdOffset); raf.readFully(it) }
        val out = ArrayList<Entry>()
        var p = 0
        repeat(total) {
            if (p + 46 > cd.size || u32(cd, p) != 0x02014b50L) bad("malformed central directory")
            val nameLen = u16(cd, p + 28); val extraLen = u16(cd, p + 30); val commentLen2 = u16(cd, p + 32)
            val len = 46 + nameLen + extraLen + commentLen2
            if (p + len > cd.size) bad("malformed central directory")
            val record = cd.copyOfRange(p, p + len)
            if (u32(record, 20) == 0xFFFFFFFFL || u32(record, 24) == 0xFFFFFFFFL || u32(record, 42) == 0xFFFFFFFFL) bad("zip64 entry")
            out.add(Entry(String(record, 46, nameLen, Charsets.UTF_8), record, u32(record, 42)))
            p += len
        }
        return out to tail.copyOfRange(eocd + 22, eocd + 22 + commentLen)
    }

    /**
     * Copies [input] to [output], replacing the entry [replaceName] with [replacement] (stored, not compressed) and
     * dropping every entry under [dropPrefix]. The output is written to a temporary file next to it and moved in place.
     */
    fun rewrite(input: File, output: File, replaceName: String, replacement: ByteArray, dropPrefix: String): Result {
        val temp = File.createTempFile("ipa-", ".part", output.absoluteFile.parentFile)
        try {
            RandomAccessFile(input, "r").use { raf ->
                val (entries, comment) = readEntries(raf)
                val target = entries.singleOrNull { it.name == replaceName } ?: bad("$replaceName missing")
                val dropped = entries.filter { it.name.startsWith(dropPrefix) }.map { it.name }
                val central = java.io.ByteArrayOutputStream()
                var kept = 0
                val channel = raf.channel
                java.io.FileOutputStream(temp).use { fos ->
                    val out = fos.channel
                    for (e in entries) {
                        if (e.name.startsWith(dropPrefix)) continue
                        val offset = out.position()
                        val record = e.central.copyOf()
                        if (e === target) {
                            val crc = CRC32().also { it.update(replacement) }.value
                            val name = e.name.toByteArray(Charsets.UTF_8)
                            val flags = e.flags and 0x0800 // keep only the UTF-8 name flag
                            val local = ByteArray(30 + name.size)
                            put32(local, 0, 0x04034b50L); put16(local, 4, 20); put16(local, 6, flags); put16(local, 8, 0)
                            put16(local, 10, u16(e.central, 12)); put16(local, 12, u16(e.central, 14))
                            put32(local, 14, crc); put32(local, 18, replacement.size.toLong()); put32(local, 22, replacement.size.toLong())
                            put16(local, 26, name.size); put16(local, 28, 0)
                            System.arraycopy(name, 0, local, 30, name.size)
                            out.write(ByteBuffer.wrap(local)); out.write(ByteBuffer.wrap(replacement))
                            put16(record, 6, 20); put16(record, 8, flags); put16(record, 10, 0)
                            put32(record, 16, crc); put32(record, 20, replacement.size.toLong()); put32(record, 24, replacement.size.toLong())
                        } else {
                            val head = ByteArray(30).also { raf.seek(e.localOffset); raf.readFully(it) }
                            if (u32(head, 0) != 0x04034b50L) bad("malformed local header")
                            val local = 30L + u16(head, 26) + u16(head, 28)
                            var length = local + e.compressedSize
                            if (e.flags and 0x08 != 0) {
                                val sig = ByteArray(4).also { raf.seek(e.localOffset + length); raf.readFully(it) }
                                length += if (u32(sig, 0) == 0x08074b50L) 16 else 12
                            }
                            if (e.localOffset + length > raf.length()) bad("entry beyond the end of the file")
                            var done = 0L
                            while (done < length) done += channel.transferTo(e.localOffset + done, length - done, out)
                        }
                        put32(record, 42, offset)
                        central.write(record)
                        kept++
                    }
                    val cdOffset = out.position()
                    out.write(ByteBuffer.wrap(central.toByteArray()))
                    val eocd = ByteBuffer.allocate(22 + comment.size).order(ByteOrder.LITTLE_ENDIAN)
                    eocd.putInt(0x06054b50).putShort(0).putShort(0).putShort(kept.toShort()).putShort(kept.toShort())
                        .putInt(central.size()).putInt(cdOffset.toInt()).putShort(comment.size.toShort()).put(comment)
                    eocd.flip(); out.write(eocd)
                    if (out.position() > 0xFFFFFFFFL) bad("output above 4 GiB")
                }
                if (!temp.renameTo(output)) java.nio.file.Files.move(temp.toPath(), output.toPath(), java.nio.file.StandardCopyOption.REPLACE_EXISTING)
                return Result(dropped, replacement.size.toLong())
            }
        } finally {
            temp.delete()
        }
    }
}
