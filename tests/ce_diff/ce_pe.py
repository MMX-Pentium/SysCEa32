"""Minimal ELF32/A32 -> WinCE ARMv4 PE32 packer for ce_diff_probe.exe and ce_diff_helper.dll."""

from pathlib import Path
import struct

SA, FA = 0x1000, 0x200


def align(n: int, a: int) -> int:
    return (n + a - 1) & -a


class Elf:
    def __init__(self, path: str | Path) -> None:
        self.data = Path(path).read_bytes()
        d = self.data
        assert d[:7] == b"\x7fELF\x01\x01\x01" and struct.unpack_from("<H", d, 18)[0] == 40
        shoff = struct.unpack_from("<I", d, 32)[0]
        entsize, count, strings = struct.unpack_from("<HHH", d, 46)
        self.sections = [
            list(struct.unpack_from("<10I", d, shoff + i * entsize)) for i in range(count)
        ]
        s = self.sections[strings]
        names = d[s[4] : s[4] + s[5]]
        self.names = [names[sec[0] :].split(b"\0", 1)[0].decode() for sec in self.sections]
        self.byname = dict(zip(self.names, self.sections))

    def payload(self, section) -> bytes:
        s = self.byname[section] if isinstance(section, str) else section
        return self.data[s[4] : s[4] + s[5]] if s[1] != 8 else b""

    def symbols(self):
        result = []
        for s in self.sections:
            if s[1] != 2:
                continue
            strings = self.payload(self.sections[s[6]])
            for off in range(s[4], s[4] + s[5], s[9]):
                name, value, size, info, other, index = struct.unpack_from("<IIIBBH", self.data, off)
                result.append(
                    (strings[name :].split(b"\0", 1)[0].decode(), value, size, info, other, index)
                )
        return result

    def undefined(self) -> set[str]:
        return {s[0] for s in self.symbols() if s[5] == 0 and (s[3] >> 4) and s[0]}


def import_payload(names: list[str], by_name: dict) -> tuple[bytearray, tuple[int, int, int]]:
    n = len(names)
    ilt, iat = 40, 40 + 4 * (n + 1)
    dll = iat + 4 * (n + 1)
    data = bytearray(dll + len(b"COREDLL.dll\0"))
    for i, name in enumerate(names):
        ordinal = by_name[name].ordinal
        if ordinal is None:
            raise ValueError(f"COREDLL export lacks fixed ordinal: {name}")
        struct.pack_into("<I", data, ilt + 4 * i, 0x80000000 | ordinal)
        struct.pack_into("<I", data, iat + 4 * i, 0x80000000 | ordinal)
    data[dll:] = b"COREDLL.dll\0"
    return data, (ilt, iat, dll)


def relocations(elf: Elf, base: int) -> tuple[bytearray, set[int]]:
    relocs: set[int] = set()
    relative = {0, 3, 28, 29, 42}
    for section in elf.sections:
        if section[1] != 9:
            continue
        target = elf.sections[section[7]]
        if not (target[2] & 2):
            continue
        for off in range(section[4], section[4] + section[5], section[9]):
            addr, info = struct.unpack_from("<II", elf.data, off)
            kind = info & 255
            if kind in (2, 38):
                assert addr >= base and addr % 4 == 0
                relocs.add(addr - base)
            elif kind not in relative:
                raise ValueError(f"unsupported ARM relocation {kind} at {addr:#x}")
    assert relocs, "image must retain base relocations"
    out = bytearray()
    for page in sorted({r & ~0xFFF for r in relocs}):
        entries = [0x3000 | (r & 0xFFF) for r in sorted(relocs) if (r & ~0xFFF) == page]
        if len(entries) % 2:
            entries.append(0)
        out += struct.pack("<II", page, 8 + 2 * len(entries))
        out += struct.pack("<" + "H" * len(entries), *entries)
    return out, relocs


def build_edata(edata_rva: int, dll_name: str, exports: list[tuple[int, str, int]]) -> bytearray:
    """Build IMAGE_EXPORT_DIRECTORY from sorted ordinals [(ordinal, name, rva)]."""
    assert exports, "DLL must export at least one symbol"
    by_ord = sorted(exports, key=lambda x: x[0])
    base_ord = by_ord[0][0]
    max_ord = by_ord[-1][0]
    num_funcs = max_ord - base_ord + 1
    by_name = sorted(exports, key=lambda x: x[1].encode("ascii"))
    num_names = len(by_name)

    eat_off = 40
    npt_off = eat_off + 4 * num_funcs
    eot_off = npt_off + 4 * num_names
    str_off = eot_off + 2 * num_names

    name_blobs = [dll_name.encode("ascii") + b"\0"] + [e[1].encode("ascii") + b"\0" for e in by_name]
    str_rvas = []
    cur = str_off
    for blob in name_blobs:
        str_rvas.append(edata_rva + cur)
        cur += len(blob)

    out = bytearray(align(cur, 4))
    struct.pack_into(
        "<IIHHIIIIIII",
        out,
        0,
        0,                  # Characteristics
        0,                  # TimeDateStamp
        0, 0,               # Major/MinorVersion
        str_rvas[0],        # Name
        base_ord,           # Base
        num_funcs,          # NumberOfFunctions
        num_names,          # NumberOfNames
        edata_rva + eat_off,
        edata_rva + npt_off,
        edata_rva + eot_off,
    )
    for ordinal, _, rva in by_ord:
        struct.pack_into("<I", out, eat_off + 4 * (ordinal - base_ord), rva)
    for idx, (ordinal, _, _) in enumerate(by_name):
        struct.pack_into("<I", out, npt_off + 4 * idx, str_rvas[idx + 1])
        struct.pack_into("<H", out, eot_off + 2 * idx, ordinal - base_ord)

    pos = str_off
    for blob in name_blobs:
        out[pos : pos + len(blob)] = blob
        pos += len(blob)
    return out


def _encode_rt_string_block(slot_map: dict[int, tuple[str, bool]]) -> bytearray:
    blk = bytearray()
    for sidx in range(16):
        if sidx in slot_map:
            text, append_nul = slot_map[sidx]
            enc = (text + ("\0" if append_nul else "")).encode("utf-16-le")
            blk += struct.pack("<H", len(enc) // 2) + enc
        else:
            blk += struct.pack("<H", 0)
    return blk


def build_multi_rsrc(
    rsrc_rva: int,
    string_blocks: dict[int, dict[int, dict[int, tuple[str, bool]]]] | None = None,
    raw_resources: dict[int, dict[int, dict[int, bytes]]] | None = None,
) -> bytearray:
    """Build a 3-level PE .rsrc section supporting multiple types (e.g. RT_BITMAP=2, RT_STRING=6, RT_RCDATA=10)."""
    merged: dict[int, dict[int, dict[int, bytes]]] = {}
    if raw_resources:
        for rtype, ids in raw_resources.items():
            for rid, langs in ids.items():
                for lid, blob in langs.items():
                    merged.setdefault(rtype, {}).setdefault(rid, {})[lid] = blob
    if string_blocks:
        for bid, langs in string_blocks.items():
            for lid, slot_map in langs.items():
                merged.setdefault(6, {}).setdefault(bid, {})[lid] = bytes(_encode_rt_string_block(slot_map))

    sorted_types = sorted(merged.keys())
    cur = 16 + 8 * len(sorted_types)  # Level 1 root dir

    type_dir_offs: dict[int, int] = {}
    lang_dir_offs: dict[tuple[int, int], int] = {}
    data_entries: list[tuple[int, int, int, int, bytes]] = []

    for rtype in sorted_types:
        type_dir_offs[rtype] = cur
        cur += 16 + 8 * len(merged[rtype])
    for rtype in sorted_types:
        for rid in sorted(merged[rtype].keys()):
            lang_dir_offs[(rtype, rid)] = cur
            cur += 16 + 8 * len(merged[rtype][rid])
    for rtype in sorted_types:
        for rid in sorted(merged[rtype].keys()):
            for lid in sorted(merged[rtype][rid].keys()):
                data_entries.append((rtype, rid, lid, cur, merged[rtype][rid][lid]))
                cur += 16

    out = bytearray(align(cur, 4))

    # Level 1: Types
    struct.pack_into("<IIHHHH", out, 0, 0, 0, 0, 0, 0, len(sorted_types))
    for i, rtype in enumerate(sorted_types):
        struct.pack_into("<II", out, 16 + 8 * i, rtype, 0x80000000 | type_dir_offs[rtype])

    # Level 2: IDs per Type
    for rtype in sorted_types:
        rids = sorted(merged[rtype].keys())
        td_off = type_dir_offs[rtype]
        struct.pack_into("<IIHHHH", out, td_off, 0, 0, 0, 0, 0, len(rids))
        for i, rid in enumerate(rids):
            struct.pack_into("<II", out, td_off + 16 + 8 * i, rid, 0x80000000 | lang_dir_offs[(rtype, rid)])

    # Level 3: Langs + IMAGE_RESOURCE_DATA_ENTRY + payloads
    de_lookup = {(rt, ri, li): off for (rt, ri, li, off, _) in data_entries}
    for rtype in sorted_types:
        for rid in sorted(merged[rtype].keys()):
            lids = sorted(merged[rtype][rid].keys())
            ld_off = lang_dir_offs[(rtype, rid)]
            struct.pack_into("<IIHHHH", out, ld_off, 0, 0, 0, 0, 0, len(lids))
            for i, lid in enumerate(lids):
                de_off = de_lookup[(rtype, rid, lid)]
                struct.pack_into("<II", out, ld_off + 16 + 8 * i, lid, de_off)
                blob = merged[rtype][rid][lid]
                while len(out) % 4:
                    out.append(0)
                p_off = len(out)
                out.extend(blob)
                struct.pack_into("<IIII", out, de_off, rsrc_rva + p_off, len(blob), 1200, 0)

    return out


def write_pe(
    elf_path: str | Path,
    out: str | Path,
    names: list[str],
    by_name: dict,
    entry_symbol: str,
    base: int,
    *,
    is_dll: bool = False,
    export_specs: list[tuple[int, str]] | None = None,
    string_blocks: dict | None = None,
    raw_resources: dict | None = None,
) -> int:
    elf = Elf(elf_path)
    symbols = {s[0]: s[1] for s in elf.symbols()}
    entry = symbols[entry_symbol] - base
    assert entry and not (entry & 1)

    sections = []
    flags = {
        ".text": 0x60000020,
        ".rdata": 0x40000040,
        ".data": 0xC0000040,
        ".bss": 0xC0000080,
        ".idata": 0xC0000040,
    }
    for name in flags:
        s = elf.byname.get(name)
        if s and s[5]:
            sections.append([name, s[3] - base, s[5], elf.payload(s), flags[name]])

    irva = 0
    iat = 0
    if names:
        blob, (ilt, iat, dll) = import_payload(names, by_name)
        idata = next(s for s in sections if s[0] == ".idata")
        assert len(blob) == idata[2]
        irva = idata[1]
        struct.pack_into("<5I", blob, 0, irva + ilt, 0, 0, irva + dll, irva + iat)
        idata[3] = blob

    erva = 0
    elen = 0
    if export_specs:
        erva = align(max(s[1] + s[2] for s in sections), SA)
        resolved = [(ordinal, sym_name, symbols[sym_name] - base) for ordinal, sym_name in export_specs]
        eblob = build_edata(erva, Path(out).name, resolved)
        elen = len(eblob)
        sections.append([".edata", erva, elen, eblob, 0x40000040])

    reloc, fixups = relocations(elf, base)
    rrva = align(max(s[1] + s[2] for s in sections), SA)
    sections.append([".reloc", rrva, len(reloc), reloc, 0x42000040])

    rsrc_rva = 0
    rsrc_len = 0
    if string_blocks or raw_resources:
        rsrc_rva = align(max(s[1] + s[2] for s in sections), SA)
        rsrc_blob = build_multi_rsrc(rsrc_rva, string_blocks=string_blocks, raw_resources=raw_resources)
        rsrc_len = len(rsrc_blob)
        sections.append([".rsrc", rsrc_rva, rsrc_len, rsrc_blob, 0x40000040])

    assert sections and sections[0][1] == SA
    for prev, cur in zip(sections, sections[1:]):
        expected = align(prev[1] + prev[2], SA)
        assert cur[1] == expected, f"section {cur[0]} RVA {cur[1]:#x} != {expected:#x}"

    headers = align(0x80 + 24 + 224 + 40 * len(sections), FA)
    data = bytearray(headers)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    chars = 0x2102 if is_dll else 0x0102
    struct.pack_into("<HHIIIHH", data, 0x84, 0x01C0, len(sections), 0, 0, 0, 224, chars)
    opt = 0x98
    struct.pack_into("<HBB", data, opt, 0x10B, 14, 0)
    raw_code = sum(align(len(s[3]), FA) for s in sections if s[4] & 0x20)
    raw_data = sum(align(len(s[3]), FA) for s in sections if s[4] & 0x40)
    bss = sum(s[2] for s in sections if s[0] == ".bss")
    text_rva = next((s[1] for s in sections if s[0] == ".text"), 0)
    data_rva = next((s[1] for s in sections if s[0] in (".rdata", ".data")), text_rva)
    image_end = max(s[1] + s[2] for s in sections)
    struct.pack_into("<6I", data, opt + 4, raw_code, raw_data, bss, entry, text_rva, data_rva)
    struct.pack_into("<3I", data, opt + 28, base, SA, FA)
    struct.pack_into("<6H", data, opt + 40, 4, 0, 0, 0, 4, 0)
    struct.pack_into("<4I", data, opt + 52, 0, align(image_end, SA), headers, 0)
    struct.pack_into("<HH", data, opt + 68, 9, 0)
    # Use WinCE standard 64 KiB stack reserve / 4 KiB commit so real CE behaves naturally.
    struct.pack_into("<6I", data, opt + 72, 0x10000, 0x1000, 0x100000, 0x1000, 0, 16)
    if elen:
        struct.pack_into("<II", data, opt + 96 + 0 * 8, erva, elen)
    if names:
        struct.pack_into("<II", data, opt + 96 + 1 * 8, irva, 40)
        struct.pack_into("<II", data, opt + 96 + 12 * 8, irva + iat, 4 * (len(names) + 1))
    if rsrc_len:
        struct.pack_into("<II", data, opt + 96 + 2 * 8, rsrc_rva, rsrc_len)
    struct.pack_into("<II", data, opt + 96 + 5 * 8, rrva, len(reloc))

    for i, (name, rva, size, payload, characteristics) in enumerate(sections):
        off = opt + 224 + 40 * i
        data[off : off + 8] = name.encode().ljust(8, b"\0")
        rp = len(data) if payload else 0
        rs = align(len(payload), FA)
        struct.pack_into("<6IHHI", data, off + 8, size, rva, rs, rp, 0, 0, 0, 0, characteristics)
        data.extend(payload)
        data.extend(b"\0" * (rs - len(payload)))

    Path(out).write_bytes(data)
    return len(fixups)
