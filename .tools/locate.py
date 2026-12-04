"""EnginePatch locate tool: check catalog entries against an exe without starting the game.

Usage (Python 3, no extra packages):
  python locate.py <exe>                         check all entries of catalog.json
  python locate.py <exe> --catalog <file> ...    use another catalog.json (default: ../EnginePatch/catalog.json
                                                 next to this script, as in the repository)
  python locate.py <exe> MyMod.json ...          also check the "catalog" entries and "values" of mod files
  python locate.py <exe> --anchor "<string>"     show every code reference to a string and the bytes behind it
                                                 (to find a pattern, "window", "at" and "occurrence" for a new entry)

It uses the same rules as dsound.dll: anchor string (exactly once, as a whole zero-terminated string) ->
4-byte code references to its address -> patterns searched in the window [from, to) counted from the END of
that 4-byte reference -> without "occurrence" exactly one match -> "vanilla" must be there. "builds" are used
if the signature fails. Run it for every exe you want to support (Wiggles.exe of the CD, Diggles.exe of Steam/GOG).
"""
import json
import os
import struct
import sys

FEATURES = {"values", "catalog", "occurrence", "builds"}


def load_image(path):
    """maps the exe like Windows does (sections at their RVA) and returns (image, base, exe id, exec ranges)"""
    d = open(path, "rb").read()
    pe = struct.unpack_from("<I", d, 0x3C)[0]
    if d[pe:pe + 4] != b"PE\0\0":
        sys.exit(f"{path}: not a PE file")
    nsec, = struct.unpack_from("<H", d, pe + 6)
    ts, = struct.unpack_from("<I", d, pe + 8)
    optsize, = struct.unpack_from("<H", d, pe + 20)
    opt = pe + 24
    entry, = struct.unpack_from("<I", d, opt + 16)
    base, = struct.unpack_from("<I", d, opt + 28)
    size, = struct.unpack_from("<I", d, opt + 56)
    hdrsize, = struct.unpack_from("<I", d, opt + 60)
    img = bytearray(size)
    img[:hdrsize] = d[:hdrsize]
    execs = []
    for i in range(nsec):
        name, vsize, rva, rsize, roff = struct.unpack_from("<8sIIII", d, opt + optsize + i * 40)
        chars, = struct.unpack_from("<I", d, opt + optsize + i * 40 + 36)
        if name.startswith(b"UPX"):
            sys.exit(f"{path}: UPX packed exe is not supported")
        img[rva:rva + min(rsize, vsize or rsize)] = d[roff:roff + min(rsize, vsize or rsize)]
        if chars & 0x20000000:
            execs.append((rva, rva + (vsize or rsize)))
    return img, base, f"{ts:08X}_{entry:08X}", execs


def compile_pattern(text):
    pat = []
    for b in text.split():
        if len(b) != 2:
            raise ValueError(f"bad pattern byte '{b}' (two characters each, ?? = any byte)")
        hi = None if b[0] == "?" else int(b[0], 16)
        lo = None if b[1] == "?" else int(b[1], 16)
        pat.append((((hi or 0) << 4) | (lo or 0), (0 if hi is None else 0xF0) | (0 if lo is None else 0x0F)))
    return pat


def number(v):
    if isinstance(v, bool):
        raise ValueError("true/false is not a number")
    if isinstance(v, int):
        return v
    if isinstance(v, str):
        s = v.strip()
        return int(s, 16) if s.lstrip("+-").lower().startswith("0x") else int(s, 10)
    raise ValueError(f"{v!r} is not a whole number")


class Image:
    def __init__(self, path):
        self.img, self.base, self.exeid, self.execs = load_image(path)

    def strings(self, text):
        needle = b"\0" + text.encode("latin-1") + b"\0"
        out, i = [], self.img.find(needle)
        while i >= 0:
            out.append(i + 1)
            i = self.img.find(needle, i + 1)
        return out

    def xrefs(self, rva):
        needle = struct.pack("<I", self.base + rva)
        out = []
        for a, b in self.execs:
            i = self.img.find(needle, a, b)
            while i >= 0:
                out.append(i)
                i = self.img.find(needle, i + 1, b)
        return out

    def read(self, kind, rva, length=0):
        if kind == "int32":
            return struct.unpack_from("<i", self.img, rva)[0]
        if kind == "int8":
            return struct.unpack_from("<b", self.img, rva)[0]
        end = self.img.find(b"\0", rva)
        return self.img[rva:end].decode("latin-1")

    def locate(self, e):
        """returns (rva, how) or raises ValueError with the reason"""
        kind, vanilla = e["type"], e["vanilla"]
        if kind != "cstring":
            vanilla = number(vanilla)
        error = None
        loc = e.get("locate")
        if loc:
            try:
                return self._signature(kind, vanilla, loc), "signature"
            except ValueError as ex:
                error = str(ex)
        for exe, b in (e.get("builds") or {}).items():
            if exe.upper() == self.exeid:
                rva = number(b["rva"])
                if self.read(kind, rva) != vanilla:
                    raise ValueError(f"builds: {self.read(kind, rva)!r} at RVA {rva:#x} instead of vanilla {vanilla!r}")
                return rva, "builds"
        raise ValueError(error or f"no address for this exe ({self.exeid}) in \"builds\"")

    def _signature(self, kind, vanilla, loc):
        s = self.strings(loc["anchor"])
        if len(s) != 1:
            raise ValueError("anchor string not unique" if s else "anchor string not found")
        if kind == "cstring":
            if self.read(kind, s[0]) != vanilla:
                raise ValueError("unexpected string")
            return s[0]
        refs = self.xrefs(s[0])
        if not refs:
            raise ValueError("no code reference to anchor")
        x = loc.get("xref", "last")
        idx = -1 if x == "last" else 0 if x == "first" else number(x)
        if idx >= len(refs):
            raise ValueError(f"reference index {idx} out of range ({len(refs)} references)")
        ref = refs[idx]
        frm, to = loc["window"]
        pats = [(compile_pattern(p["bytes"]), number(p["at"])) for p in loc["patterns"]]
        hits = []
        for p in range(ref + 4 + frm, ref + 4 + to):
            for pat, at in pats:
                if all((self.img[p + i] & m) == v for i, (v, m) in enumerate(pat)):
                    hits.append(p + at)
        occ = loc.get("occurrence")
        if not hits:
            raise ValueError("pattern not found")
        if not occ and len(hits) != 1:
            offs = ", ".join(f"+{h - ref - 4}" for h in hits[:8])
            raise ValueError(f"pattern ambiguous: {len(hits)} matches (value at window offset {offs}), set \"occurrence\"")
        if occ and len(hits) < occ:
            raise ValueError(f"only {len(hits)} matches, \"occurrence\" is {occ}")
        rva = hits[(occ or 1) - 1]
        if self.read(kind, rva) != vanilla:
            raise ValueError(f"unexpected value {self.read(kind, rva)} instead of vanilla {vanilla}")
        return rva


def check(img, entries, values):
    ok = True
    for e in entries:
        try:
            rva, how = img.locate(e)
            val = img.read(e["type"], rva)
            line = f"OK    {e['id']:30} {how:9} RVA {rva:#08x}  (VA {img.base + rva:#x} at base {img.base:#x})  value {val!r}"
        except (ValueError, KeyError) as ex:
            ok = False
            line = f"FAIL  {e['id']:30} {ex}"
        if e["id"] in values:
            line += f"  -> set {values[e['id']]!r}"
        print(line)
    known = {e["id"] for e in entries}
    for i in values:
        if i not in known:
            ok = False
            print(f"FAIL  {i:30} unknown id (not in catalog.json and not defined in the given mod files)")
    return ok


def dump(img, anchor):
    s = img.strings(anchor)
    print(f'anchor "{anchor}": {len(s)} string(s)' + (f" at RVA {s[0]:#x}" if s else ""))
    if len(s) != 1:
        return
    refs = img.xrefs(s[0])
    print(f"{len(refs)} code reference(s); \"xref\": \"first\" = 0, \"last\" = {len(refs) - 1}")
    for n, r in enumerate(refs):
        print(f"\nxref {n}: reference at RVA {r:#x} (instruction starts a few bytes before)."
              f" Window offsets count from RVA {r + 4:#x}:")
        for off in range(0, 160, 16):
            chunk = img.img[r + 4 + off:r + 4 + off + 16]
            print(f"  +{off:<4} " + " ".join(f"{b:02X}" for b in chunk))


def main(argv):
    if len(argv) < 2 or argv[1] in ("-h", "--help"):
        print(__doc__)
        return 2
    img = Image(argv[1])
    print(f"{os.path.basename(argv[1])}: exe id {img.exeid}, image base {img.base:#x}")
    if len(argv) > 3 and argv[2] == "--anchor":
        dump(img, argv[3])
        return 0
    args = argv[2:]
    catalog = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "EnginePatch", "catalog.json")
    if len(args) > 1 and args[0] == "--catalog":
        catalog, args = args[1], args[2:]
    if not os.path.isfile(catalog):
        sys.exit(f"catalog.json not found ({catalog}): pass it with --catalog <file>, e.g. EnginePatch/catalog.json of the game folder")
    entries, values, defined = [], {}, {}
    for e in json.load(open(catalog, encoding="utf-8-sig"))["values"]:
        entries.append(e)
        defined[e["id"]] = "catalog.json"
    for f in args:
        doc = json.load(open(f, encoding="utf-8-sig"))
        name = os.path.basename(f)
        missing = set(doc.get("require", [])) - FEATURES
        if missing:
            print(f"NOTE  {name}: requires {sorted(missing)}, which this EnginePatch does not know")
        for e in doc.get("catalog", []):
            if e["id"] in defined:
                print(f"NOTE  {name}: {e['id']} is already defined in {defined[e['id']]}")
                if defined[e["id"]] == "catalog.json":
                    continue
            entries.append(e)
            defined[e["id"]] = name
        for k, v in doc.get("values", {}).items():
            if isinstance(v, str) and v.startswith("$print:"):
                v = f"{v} (set by the mod manager)"
            values[k] = v
    return 0 if check(img, entries, values) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
