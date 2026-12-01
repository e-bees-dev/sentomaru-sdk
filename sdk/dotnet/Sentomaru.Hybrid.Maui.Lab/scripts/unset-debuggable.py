"""Lab only (D-05d-6): turn `android:debuggable` off in an APK's binary manifest, then the caller aligns and signs it again.

The .NET for Android Release build of the lab does not start on the emulator (UnsatisfiedLinkError on MauiApplication.n_onCreate: the
Mono runtime never initialises), so the non-debuggable scenario of the RASP run uses the Debug build with this one flag off. Nothing else
changes; the result is checked with `aapt2 dump badging` (no `application-debuggable`).

    python3 scripts/unset-debuggable.py in.apk out-unsigned.apk
"""
import struct
import sys
import zipfile

RES_XML_RESOURCE_MAP = 0x0180
RES_XML_START_ELEMENT = 0x0102
ATTR_DEBUGGABLE = 0x0101000F  # android:debuggable
TYPE_BOOLEAN = 0x12


def unset_debuggable(manifest: bytes) -> bytes:
    data = bytearray(manifest)
    pos = struct.unpack_from("<H", data, 2)[0]  # header size of the XML chunk
    attr_index = None
    changed = 0
    while pos + 8 <= len(data):
        kind, header, size = struct.unpack_from("<HHI", data, pos)
        if kind == RES_XML_RESOURCE_MAP:
            ids = struct.unpack_from(f"<{(size - header) // 4}I", data, pos + header)
            attr_index = ids.index(ATTR_DEBUGGABLE) if ATTR_DEBUGGABLE in ids else None
        elif kind == RES_XML_START_ELEMENT and attr_index is not None:
            base = pos + header  # ext: ns, name, attrStart, attrSize, attrCount, ...
            attr_start, attr_size, attr_count = struct.unpack_from("<HHH", data, base + 8)
            for i in range(attr_count):
                a = base + attr_start + i * attr_size  # ns, name, rawValue, size(2), res0(1), dataType(1), data(4)
                name = struct.unpack_from("<I", data, a + 4)[0]
                dtype = data[a + 15]
                if name == attr_index and dtype == TYPE_BOOLEAN and struct.unpack_from("<I", data, a + 16)[0] != 0:
                    struct.pack_into("<I", data, a + 16, 0)
                    changed += 1
        pos += size
    if changed != 1:
        raise SystemExit(f"expected one android:debuggable=true, found {changed}")
    return bytes(data)


def main(src: str, dst: str) -> None:
    with zipfile.ZipFile(src) as zin, zipfile.ZipFile(dst, "w") as zout:
        for item in zin.infolist():
            if item.filename.startswith("META-INF/") and item.filename.upper().endswith((".SF", ".RSA", ".DSA", ".EC", ".MF")):
                continue  # the signature is made again
            payload = zin.read(item.filename)
            if item.filename == "AndroidManifest.xml":
                payload = unset_debuggable(payload)
            zout.writestr(item, payload, compress_type=item.compress_type)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
