#!/usr/bin/env python3
"""Stdlib-only PE32/PE32+, .def, and UPX primitives shared by WCECL scripts.

This module is the single source of truth for low-level parsing that used to be
duplicated across ``wce_compat.py``, ``check_wce_imports.py``,
``extract_ce_exports.py``, ``wce_static_audit.py``, and
``gen_coredll_def.py``.  It has no third-party dependencies and preserves the
public behaviour of the per-script helpers it replaces.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
import struct
from typing import Iterable

# ---------------------------------------------------------------------------
# PE constants
# ---------------------------------------------------------------------------

IMAGE_DIRECTORY_ENTRY_EXPORT = 0
IMAGE_DIRECTORY_ENTRY_IMPORT = 1
IMAGE_DIRECTORY_ENTRY_EXCEPTION = 3
IMAGE_DIRECTORY_ENTRY_BASERELOC = 5
IMAGE_DIRECTORY_ENTRY_IAT = 12

PE32_MAGIC = 0x10B
PE32PLUS_MAGIC = 0x20B

UPX_SECTION_NAMES = frozenset({"UPX0", "UPX1", "UPX2"})
UPX_SIGNATURE = b"UPX!"

# Exports whose A32 entry veneer must stay the direct 12-byte tail jump
# (``ldr r12, [pc, #0]``; ``bx r12``; ``.long target``).  They inspect or
# restore the caller's SP/LR directly, or are runtime helpers that must not be
# wrapped in a stack-realignment frame.  ``gen_coredll_def.py`` emits this form
# for these names (plus the ``__rt_*`` runtime-helper prefix) and
# ``api_audit.py`` verifies the built EAT against it.
A32_DIRECT_ONLY_EXPORTS = frozenset(
    {
        "setjmp",
        "longjmp",
        "_alloca_probe",
        "__chkstk",
        "_except_handler4_common",
        "__CxxFrameHandler",
        "_CxxThrowException",
        "RaiseException",
        "RtlUnwind",
        "RtlCaptureContext",
    }
)
A32_DIRECT_ONLY_PREFIXES = ("__rt_",)


def is_direct_only_export(name: str) -> bool:
    """Return True when ``name`` must use the direct 12-byte A32 veneer."""
    return name in A32_DIRECT_ONLY_EXPORTS or name.startswith(A32_DIRECT_ONLY_PREFIXES)


# ---------------------------------------------------------------------------
# PE image
# ---------------------------------------------------------------------------


class PEError(ValueError):
    """Malformed or unsupported PE image."""


@dataclass
class Section:
    name: str
    virtual_address: int
    virtual_size: int
    raw_pointer: int
    raw_size: int


@dataclass
class ImportSymbol:
    dll: str
    ordinal: int | None = None
    name: str | None = None


@dataclass
class ImportDescriptor:
    dll: str
    lookup_rva: int
    iat_rva: int
    symbols: list[ImportSymbol] = field(default_factory=list)
    first_iat_value: int | None = None
    first_iat_source: str = "file"


class PEImage:
    """Parse PE32/PE32+ headers, sections, directories, imports, and RVAs."""

    def __init__(self, path: str):
        self.path = path
        with open(path, "rb") as f:
            self.data = f.read()

        if len(self.data) < 0x40 or self.data[:2] != b"MZ":
            raise PEError("not an MZ/PE file")

        self.e_lfanew = self.u32(0x3C)
        if self.e_lfanew + 24 > len(self.data):
            raise PEError("e_lfanew out of range")
        if self.u32(self.e_lfanew) != 0x00004550:
            raise PEError("missing PE signature")

        self.machine = self.u16(self.e_lfanew + 4)
        self.number_of_sections = self.u16(self.e_lfanew + 6)
        self.size_of_optional_header = self.u16(self.e_lfanew + 20)
        self.characteristics = self.u16(self.e_lfanew + 22)
        self.optional = self.e_lfanew + 24
        if self.optional + 2 > len(self.data):
            raise PEError("optional header truncated")

        self.magic = self.u16(self.optional)
        if self.magic == PE32_MAGIC:
            self.is_64 = False
            self.image_base = self.u32(self.optional + 28)
            self.subsystem = self.u16(self.optional + 68)
            self.number_of_rva_and_sizes = self.u32(self.optional + 92)
            self.data_directories = self.optional + 96
        elif self.magic == PE32PLUS_MAGIC:
            self.is_64 = True
            self.image_base = self.u64(self.optional + 24)
            self.subsystem = self.u16(self.optional + 68)
            self.number_of_rva_and_sizes = self.u32(self.optional + 108)
            self.data_directories = self.optional + 112
        else:
            raise PEError(f"unsupported optional header magic 0x{self.magic:04X}")

        self.entry_rva = self.u32(self.optional + 16)
        self.size_of_image = self.u32(self.optional + 56)
        self.size_of_headers = self.u32(self.optional + 60)

        self.sections: list[Section] = []
        section_table = self.optional + self.size_of_optional_header
        if section_table + self.number_of_sections * 40 > len(self.data):
            raise PEError("section table out of range")
        for i in range(self.number_of_sections):
            off = section_table + i * 40
            name = self.data[off:off + 8].split(b"\0", 1)[0].decode("latin-1")
            virtual_size, virtual_address, raw_size, raw_pointer = struct.unpack_from(
                "<IIII", self.data, off + 8
            )
            self.sections.append(
                Section(name, virtual_address, virtual_size, raw_pointer, raw_size)
            )

    def u16(self, offset: int) -> int:
        if offset + 2 > len(self.data):
            raise PEError(f"read16 out of range at 0x{offset:X}")
        return struct.unpack_from("<H", self.data, offset)[0]

    def u32(self, offset: int) -> int:
        if offset + 4 > len(self.data):
            raise PEError(f"read32 out of range at 0x{offset:X}")
        return struct.unpack_from("<I", self.data, offset)[0]

    def u64(self, offset: int) -> int:
        if offset + 8 > len(self.data):
            raise PEError(f"read64 out of range at 0x{offset:X}")
        return struct.unpack_from("<Q", self.data, offset)[0]

    def directory(self, index: int) -> tuple[int, int]:
        if index >= self.number_of_rva_and_sizes:
            return 0, 0
        off = self.data_directories + index * 8
        if off + 8 > len(self.data):
            return 0, 0
        return self.u32(off), self.u32(off + 4)

    def rva_to_offset(self, rva: int) -> int | None:
        for section in self.sections:
            span = max(section.virtual_size, section.raw_size)
            if section.virtual_address <= rva < section.virtual_address + span:
                delta = rva - section.virtual_address
                if delta >= section.raw_size:
                    return None
                offset = section.raw_pointer + delta
                if offset >= len(self.data):
                    return None
                return offset
        return None

    def read_cstring_rva(self, rva: int, limit: int = 4096) -> str | None:
        offset = self.rva_to_offset(rva)
        if offset is None:
            return None
        end = self.data.find(b"\0", offset, min(len(self.data), offset + limit))
        if end < 0:
            return None
        return self.data[offset:end].decode("latin-1", errors="replace")

    def read_u32_rva(self, rva: int) -> tuple[int | None, str]:
        offset = self.rva_to_offset(rva)
        if offset is None:
            return None, "bss/out-of-file"
        if offset + 4 > len(self.data):
            return None, "truncated"
        return struct.unpack_from("<I", self.data, offset)[0], "file"

    def imports(self) -> list[ImportDescriptor]:
        import_rva, import_size = self.directory(IMAGE_DIRECTORY_ENTRY_IMPORT)
        descriptors: list[ImportDescriptor] = []
        if not import_rva or not import_size:
            return descriptors

        import_offset = self.rva_to_offset(import_rva)
        if import_offset is None:
            return descriptors

        max_desc = min(import_size // 20, 4096)
        for i in range(max_desc):
            off = import_offset + i * 20
            if off + 20 > len(self.data):
                break
            oft, timestamp, forwarder, name_rva, ft = struct.unpack_from(
                "<IIIII", self.data, off
            )
            if not any((oft, timestamp, forwarder, name_rva, ft)):
                break

            dll = self.read_cstring_rva(name_rva) or f"<bad-name@0x{name_rva:X}>"
            desc = ImportDescriptor(dll=dll, lookup_rva=oft, iat_rva=ft)
            first, source = self.read_u32_rva(ft) if ft else (None, "none")
            desc.first_iat_value = first
            desc.first_iat_source = source

            thunk_rva = oft if oft else ft
            if thunk_rva:
                for n in range(65536):
                    value, _ = self.read_u32_rva(thunk_rva + n * 4)
                    if not value:
                        break
                    if value & 0x80000000:
                        desc.symbols.append(
                            ImportSymbol(dll=dll, ordinal=value & 0xFFFF)
                        )
                    else:
                        symbol_name = self.read_cstring_rva((value & 0x7FFFFFFF) + 2)
                        desc.symbols.append(
                            ImportSymbol(dll=dll, name=symbol_name or f"<bad-rva@0x{value:X}>")
                        )
            descriptors.append(desc)

        return descriptors


# ---------------------------------------------------------------------------
# Export table (EAT)
# ---------------------------------------------------------------------------

MAX_EXPORT_TABLE_ENTRIES = 262144


def section_range_offset(pe: PEImage, rva: int, size: int) -> int:
    """Return the file offset for a range fully inside one section.

    Raises ``PEError`` when the RVA is not backed by a single section, so a
    malformed table cannot read across section boundaries.
    """
    for section in pe.sections:
        delta = rva - section.virtual_address
        if 0 <= delta <= section.raw_size and size <= section.raw_size - delta:
            offset = section.raw_pointer + delta
            if offset + size <= len(pe.data):
                return offset
    raise PEError(f"unbacked RVA range 0x{rva:X}+0x{size:X}")


def read_section_bytes(pe: PEImage, rva: int, size: int) -> bytes:
    """Read file-backed bytes within one section (never spill into another)."""
    offset = section_range_offset(pe, rva, size)
    return pe.data[offset:offset + size]


@dataclass(frozen=True)
class ExportTable:
    """Raw (pre-veneer) export directory contents.

    ``index_to_name`` maps a function-table index (not an ordinal) to the
    export name; unnamed ordinal-only exports are absent from the mapping.
    """

    directory_rva: int
    directory_size: int
    ordinal_base: int
    function_rvas: tuple[int, ...]
    index_to_name: dict[int, str]


def _read_name(pe: PEImage, rva: int, limit: int) -> str | None:
    """Read a NUL-terminated export name without spilling outside the file."""
    offset = pe.rva_to_offset(rva)
    if offset is None:
        return None
    end = pe.data.find(b"\0", offset, min(len(pe.data), offset + limit))
    if end < 0:
        return None
    return pe.data[offset:end].decode("latin-1", errors="replace")


def read_export_table(
    pe: PEImage,
    *,
    require_functions: bool = True,
    name_limit: int = 4096,
    max_entries: int | None = None,
) -> ExportTable | None:
    """Parse the export directory of ``pe``.

    Returns ``None`` when the image has no export directory.  With
    ``require_functions=False`` a missing/unbacked AddressOfFunctions table
    also returns ``None`` instead of raising (used by the reference extractor,
    which historically treated that case as "no exports").
    """
    export_rva, export_size = pe.directory(IMAGE_DIRECTORY_ENTRY_EXPORT)
    if not export_rva or not export_size:
        return None

    if require_functions:
        export_off = section_range_offset(pe, export_rva, 40)
    else:
        export_off = pe.rva_to_offset(export_rva)
        if export_off is not None and export_off + 40 > len(pe.data):
            export_off = None
    if export_off is None:
        raise PEError("export directory out of range")

    (
        _characteristics,
        _timestamp,
        _major,
        _minor,
        _name_rva,
        ordinal_base,
        number_of_functions,
        number_of_names,
        address_of_functions,
        address_of_names,
        address_of_name_ordinals,
    ) = struct.unpack_from("<IIHHIIIIIII", pe.data, export_off)

    if max_entries is not None and max(number_of_functions, number_of_names) > max_entries:
        raise PEError("export table count limit exceeded")

    # Validate every table extent against a single section before looping, so
    # malformed count fields cannot drive unbounded or cross-section reads.
    # The reference extractor opts into the lenient path (require_functions=
    # False), matching its historical "no exports" handling.
    if require_functions:
        for table_rva, count, width in (
            (address_of_functions, number_of_functions, 4),
            (address_of_names, number_of_names, 4),
            (address_of_name_ordinals, number_of_names, 2),
        ):
            if count:
                section_range_offset(pe, table_rva, count * width)

    functions_off = pe.rva_to_offset(address_of_functions)
    if functions_off is None:
        if not require_functions:
            return None
        raise PEError("AddressOfFunctions RVA out of range")
    if functions_off + number_of_functions * 4 > len(pe.data):
        raise PEError("AddressOfFunctions table out of range")

    if number_of_functions:
        function_rvas = struct.unpack_from(
            f"<{number_of_functions}I", pe.data, functions_off
        )
    else:
        function_rvas = ()

    index_to_name: dict[int, str] = {}
    if number_of_names:
        names_off = pe.rva_to_offset(address_of_names)
        ordinals_off = pe.rva_to_offset(address_of_name_ordinals)
        if names_off is not None and ordinals_off is not None:
            if names_off + number_of_names * 4 > len(pe.data):
                raise PEError("AddressOfNames table out of range")
            if ordinals_off + number_of_names * 2 > len(pe.data):
                raise PEError("AddressOfNameOrdinals table out of range")
            for i in range(number_of_names):
                name_rva = struct.unpack_from("<I", pe.data, names_off + i * 4)[0]
                ordinal_index = struct.unpack_from(
                    "<H", pe.data, ordinals_off + i * 2
                )[0]
                name = _read_name(pe, name_rva, name_limit)
                if name is not None:
                    index_to_name[ordinal_index] = name

    return ExportTable(
        directory_rva=export_rva,
        directory_size=export_size,
        ordinal_base=ordinal_base,
        function_rvas=function_rvas,
        index_to_name=index_to_name,
    )


# ---------------------------------------------------------------------------
# .def grammar
# ---------------------------------------------------------------------------

DEF_LINE_RE = re.compile(r"^(\S+)\s*(?:=\s*(\S+))?\s*(@\d+)?(.*)$")


@dataclass(frozen=True)
class DefLine:
    """One parsed EXPORTS line (comment stripped, whitespace trimmed)."""

    name: str
    target: str | None
    ordinal: int | None
    ordinal_token: str | None
    rest: str
    tokens: tuple[str, ...]


def strip_def_comment(raw_line: str) -> str:
    """Strip a ``;`` comment and surrounding whitespace from a .def line."""
    return raw_line.split(";", 1)[0].strip()


def parse_def_line(stripped: str) -> DefLine | None:
    """Parse one EXPORTS line using the shared ``DEF_LINE_RE`` grammar."""
    match = DEF_LINE_RE.match(stripped)
    if match is None:
        return None
    name, target, ordinal_token, rest = match.groups()
    tokens = tuple(token.upper() for token in rest.split()) if rest else ()
    return DefLine(
        name=name,
        target=target or None,
        ordinal=int(ordinal_token[1:]) if ordinal_token else None,
        ordinal_token=ordinal_token,
        rest=rest or "",
        tokens=tokens,
    )


# ---------------------------------------------------------------------------
# UPX detection
# ---------------------------------------------------------------------------


def is_upx_section_name(name: str) -> bool:
    """Match ``UPX0``/``UPX1``/``UPX2`` with optional leading ``.`` or spaces."""
    return name.strip(" .").upper() in UPX_SECTION_NAMES


def detect_upx_sections(sections: Iterable[Section]) -> bool:
    """Return True when any section is a UPX packer section."""
    return any(is_upx_section_name(section.name) for section in sections)


def has_upx_signature(data: bytes) -> bool:
    """Return True when the UPX marker appears anywhere in the image."""
    return UPX_SIGNATURE in data


def is_upx_packed(data: bytes, sections: Iterable[Section]) -> bool:
    """Combine section-name and in-file UPX marker detection."""
    return has_upx_signature(data) or detect_upx_sections(sections)
