#!/usr/bin/env python3
import argparse
import json
import lzma
import sys

FORBIDDEN_WIRE_BYTES = set(range(0xF0, 0x100)) | set(range(0xB1, 0xBB)) | {0xBC, 0xE2}


def is_wire_safe(comp: bytes, xor_key: int) -> bool:
    if ((len(comp) & 0xFF) ^ xor_key) in FORBIDDEN_WIRE_BYTES:
        return False
    for off in range(0, len(comp), 32):
        if (comp[off] ^ xor_key) in FORBIDDEN_WIRE_BYTES:
            return False
    return True


def compress_definition(minified_json: str, xor_key: int | None) -> bytes:
    if xor_key is None:
        return lzma.compress(minified_json.encode("utf-8"))

    raw_bytes = minified_json.encode("utf-8")
    expected = json.loads(minified_json)

    candidates: list[bytes] = []
    for preset in [6, 5, 7, 4, 8, 3, 9, 2, 1, 0, 6 | lzma.PRESET_EXTREME, 9 | lzma.PRESET_EXTREME]:
        candidates.append(lzma.compress(raw_bytes, preset=preset))

    for comp in candidates:
        if is_wire_safe(comp, xor_key):
            assert json.loads(lzma.decompress(comp).decode("utf-8")) == expected
            return comp

    for lc in range(0, 5):
        for lp in range(0, 5 - lc):
            for pb in range(0, 5):
                filters = [{"id": lzma.FILTER_LZMA2, "preset": 6, "lc": lc, "lp": lp, "pb": pb}]
                comp = lzma.compress(raw_bytes, format=lzma.FORMAT_XZ, filters=filters)
                if is_wire_safe(comp, xor_key):
                    assert json.loads(lzma.decompress(comp).decode("utf-8")) == expected
                    return comp

    for n in range(1, 256):
        padded = ("{" + " " * n + minified_json[1:]).encode("utf-8")
        comp = lzma.compress(padded)
        if is_wire_safe(comp, xor_key):
            assert json.loads(lzma.decompress(comp).decode("utf-8")) == expected
            return comp

    raise RuntimeError(f"Failed to generate wire-safe XZ definition for xor_key=0x{xor_key:02X}")


def main():
    parser = argparse.ArgumentParser(description="Generate Vial keyboard definition header.")
    parser.add_argument("input_json", help="Path to vial.json")
    parser.add_argument("output_h", help="Path to output header")
    parser.add_argument(
        "--wireless-xor-key",
        type=lambda x: int(x, 0),
        default=None,
        help="XOR key used by wireless raw HID bridge; avoids forbidden wire[0] bytes.",
    )
    args = parser.parse_args()

    with open(args.input_json, "r", encoding="utf-8") as inf:
        data = inf.read()

    # minify json
    data = json.dumps(json.loads(data), separators=(",", ":")).strip()

    # compress
    try:
        comp = compress_definition(data, args.wireless_xor_key)
    except RuntimeError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    with open(args.output_h, "w", encoding="utf-8") as outf:
        outf.write("#pragma once\n")
        outf.write("static const unsigned char keyboard_definition[] PROGMEM = {")
        arr = ["0x{:02X}".format(b) for b in comp]
        outf.write(", ".join(arr))
        outf.write("};\n")

    return 0


if __name__ == "__main__":
    sys.exit(main())
