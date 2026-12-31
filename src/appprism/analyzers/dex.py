"""Pure-Python streaming DEX binary parser with intraprocedural constant propagation."""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass

# Dalvik instruction width in 16-bit code units for opcodes 0x00..0xFF.
# Reference: https://source.android.com/docs/core/runtime/dalvik-bytecode
_OPCODE_WIDTH: tuple[int, ...] = (
    # 0x00..0x0F
    1,
    1,
    2,
    3,
    1,
    2,
    3,
    1,
    2,
    3,
    1,
    1,
    1,
    1,
    1,
    1,
    # 0x10..0x1F
    1,
    1,
    1,
    2,
    3,
    2,
    2,
    3,
    5,
    2,
    2,
    3,
    2,
    1,
    1,
    2,
    # 0x20..0x2F
    2,
    1,
    2,
    2,
    3,
    3,
    3,
    1,
    1,
    2,
    3,
    3,
    3,
    2,
    2,
    2,
    # 0x30..0x3F
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    1,
    1,
    # 0x40..0x4F
    1,
    1,
    1,
    1,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    # 0x50..0x5F
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    # 0x60..0x6F
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    3,
    3,
    # 0x70..0x7F
    3,
    3,
    3,
    1,
    3,
    3,
    3,
    3,
    3,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    # 0x80..0x8F
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    # 0x90..0x9F
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    # 0xA0..0xAF
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    # 0xB0..0xBF
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    # 0xC0..0xCF
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    # 0xD0..0xDF
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    2,
    # 0xE0..0xEF
    2,
    2,
    2,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    # 0xF0..0xFF
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    1,
    4,
    4,
    3,
    3,
    2,
    2,
)

_TYPE_NAMES = {
    "B": "byte",
    "C": "char",
    "D": "double",
    "F": "float",
    "I": "int",
    "J": "long",
    "S": "short",
    "V": "void",
    "Z": "boolean",
}
_UNKNOWN = object()
_MAX_BRANCH_TARGETS = 20_000


@dataclass(frozen=True, slots=True)
class DexCallEvent:
    dex_name: str
    dex_sha256: str
    owner_class: str
    owner_method: str
    owner_descriptor: str
    offset_code_units: int
    opcode: str
    target_signature: str  # java.lang.String#format(...) normalized
    target_raw: str  # Lcom/example/Foo;->bar(...)V
    resolved_args: tuple[tuple[int, int | str], ...]  # (param_index, const_val)


@dataclass(frozen=True, slots=True)
class DexFieldEvent:
    dex_name: str
    dex_sha256: str
    owner_class: str
    owner_method: str
    owner_descriptor: str
    offset_code_units: int
    opcode: str
    target_signature: str  # android.os.Build#FINGERPRINT


@dataclass(frozen=True, slots=True)
class DexScanStats:
    dex_name: str
    dex_sha256: str
    dex_version: str
    classes_count: int
    methods_count: int
    callsites_count: int
    field_refs_count: int
    strings_count: int
    complete: bool
    warning: str | None = None


@dataclass(frozen=True, slots=True)
class DexScanResult:
    stats: DexScanStats
    classes: tuple[str, ...]
    strings: tuple[tuple[int, str], ...]
    calls: tuple[DexCallEvent, ...]
    field_refs: tuple[DexFieldEvent, ...]


def _read_uleb128(data: bytes, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while True:
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, pos
        shift += 7
        if shift > 35:
            raise ValueError("ULEB128 overflow")


def _decode_mutf8(raw: bytes) -> str:
    """Decode Dalvik Modified UTF-8 safely without crashing on lone surrogates."""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return (
            raw.decode("utf-8", "surrogatepass")
            .encode("utf-16", "surrogatepass")
            .decode("utf-16", "replace")
        )


def _signed_16(value: int) -> int:
    return value - 0x10000 if value & 0x8000 else value


def _signed_32(value: int) -> int:
    return value - 0x100000000 if value & 0x80000000 else value


def _signed_64(value: int) -> int:
    return value - (1 << 64) if value & (1 << 63) else value


def _java_type(descriptor: str) -> str:
    dims = len(descriptor) - len(descriptor.lstrip("["))
    base = descriptor[dims:]
    if base.startswith("L") and base.endswith(";"):
        name = base[1:-1].replace("/", ".").replace("$", ".")
    else:
        name = _TYPE_NAMES.get(base, base)
    return name + "[]" * dims


def _invoke_regs(
    opcode: int, insns: bytes, word_pos: int, code_units: int
) -> tuple[int, ...]:
    """Return register numbers passed to invoke-* (0x6E..0x72) or invoke-*/range (0x74..0x78)."""
    w0 = struct.unpack_from("<H", insns, word_pos * 2)[0]
    if 0x6E <= opcode <= 0x72:
        if word_pos + 3 > code_units:
            return ()
        argc = (w0 >> 12) & 0xF
        g = (w0 >> 8) & 0xF
        w2 = struct.unpack_from("<H", insns, (word_pos + 2) * 2)[0]
        regs = (
            w2 & 0xF,
            (w2 >> 4) & 0xF,
            (w2 >> 8) & 0xF,
            (w2 >> 12) & 0xF,
            g,
        )
        return regs[: min(argc, 5)]
    if 0x74 <= opcode <= 0x78:
        if word_pos + 3 > code_units:
            return ()
        argc = (w0 >> 8) & 0xFF
        first = struct.unpack_from("<H", insns, (word_pos + 2) * 2)[0]
        return tuple(range(first, first + argc))
    return ()


def _param_is_wide(type_desc: str) -> bool:
    return type_desc in ("J", "D")


def _extract_method_events(
    *,
    data: bytes,
    code_off: int,
    dex_name: str,
    dex_sha256: str,
    owner_class: str,
    owner_method: str,
    owner_descriptor: str,
    strings: list[str],
    types: list[str],
    protos: list[tuple[tuple[str, ...], str]],
    fields: list[tuple[str, str, str]],
    methods: list[tuple[str, str, int]],
    emit_call_filter: set[str] | None,
    emit_field_filter: set[str] | None,
    call_sink: list[DexCallEvent],
    field_sink: list[DexFieldEvent],
    max_calls: int,
    max_fields: int,
) -> tuple[int, int]:
    """Scan one Dalvik code_item with lightweight constant propagation."""
    if code_off + 16 > len(data):
        return 0, 0
    _regs_sz, _ins_sz, _outs_sz, _tries_sz, _debug_off, insns_size = struct.unpack_from(
        "<HHHHI I", data, code_off
    )
    insns_start = code_off + 16
    insns_end = insns_start + insns_size * 2
    if insns_end > len(data) or insns_size == 0:
        return 0, 0
    insns = data[insns_start:insns_end]

    # Pre-pass: collect branch target code-unit offsets so we clear stale facts on joins.
    branch_targets: set[int] = set()
    pc = 0
    while pc < insns_size and len(branch_targets) < _MAX_BRANCH_TARGETS:
        word = struct.unpack_from("<H", insns, pc * 2)[0]
        op = word & 0xFF
        if op == 0x00:
            if word == 0x0100 and pc + 2 <= insns_size:
                size = struct.unpack_from("<H", insns, (pc + 1) * 2)[0]
                pc += size * 2 + 4
                continue
            if word == 0x0200 and pc + 2 <= insns_size:
                size = struct.unpack_from("<H", insns, (pc + 1) * 2)[0]
                pc += size * 4 + 2
                continue
            if word == 0x0300 and pc + 4 <= insns_size:
                elem_w = struct.unpack_from("<H", insns, (pc + 1) * 2)[0]
                elem_c = struct.unpack_from("<I", insns, (pc + 2) * 2)[0]
                pc += ((elem_c * elem_w + 1) // 2) + 4
                continue
            pc += 1
            continue
        width = _OPCODE_WIDTH[op]
        if op == 0x28:  # goto
            off = (word >> 8) & 0xFF
            if off & 0x80:
                off -= 0x100
            branch_targets.add(pc + off)
        elif op == 0x29 and pc + 2 <= insns_size:  # goto/16
            branch_targets.add(
                pc + _signed_16(struct.unpack_from("<H", insns, (pc + 1) * 2)[0])
            )
        elif op == 0x2A and pc + 3 <= insns_size:  # goto/32
            branch_targets.add(
                pc + _signed_32(struct.unpack_from("<I", insns, (pc + 1) * 2)[0])
            )
        elif 0x32 <= op <= 0x3D and pc + 2 <= insns_size:  # if-*
            branch_targets.add(
                pc + _signed_16(struct.unpack_from("<H", insns, (pc + 1) * 2)[0])
            )
        pc += width

    regs: dict[int, int | str | object] = {}
    calls_seen = 0
    fields_seen = 0
    pc = 0
    while pc < insns_size:
        if pc in branch_targets:
            regs.clear()
        word = struct.unpack_from("<H", insns, pc * 2)[0]
        op = word & 0xFF
        if op == 0x00:
            if word == 0x0100 and pc + 2 <= insns_size:
                size = struct.unpack_from("<H", insns, (pc + 1) * 2)[0]
                pc += size * 2 + 4
                continue
            if word == 0x0200 and pc + 2 <= insns_size:
                size = struct.unpack_from("<H", insns, (pc + 1) * 2)[0]
                pc += size * 4 + 2
                continue
            if word == 0x0300 and pc + 4 <= insns_size:
                elem_w = struct.unpack_from("<H", insns, (pc + 1) * 2)[0]
                elem_c = struct.unpack_from("<I", insns, (pc + 2) * 2)[0]
                pc += ((elem_c * elem_w + 1) // 2) + 4
                continue
            pc += 1
            continue

        width = _OPCODE_WIDTH[op]
        if pc + width > insns_size:
            break

        # Constant & move tracking for intraprocedural argument resolution.
        if op == 0x12:  # const/4 vA, #+B
            dst = (word >> 8) & 0xF
            val = (word >> 12) & 0xF
            if val & 0x8:
                val -= 0x10
            regs[dst] = val
        elif op == 0x13:  # const/16 vAA, #+BBBB
            dst = (word >> 8) & 0xFF
            regs[dst] = _signed_16(struct.unpack_from("<H", insns, (pc + 1) * 2)[0])
        elif op == 0x14:  # const vAA, #+BBBBBBBB
            dst = (word >> 8) & 0xFF
            regs[dst] = _signed_32(struct.unpack_from("<I", insns, (pc + 1) * 2)[0])
        elif op == 0x15:  # const/high16 vAA, #+BBBB0000
            dst = (word >> 8) & 0xFF
            regs[dst] = _signed_32(
                struct.unpack_from("<H", insns, (pc + 1) * 2)[0] << 16
            )
        elif op == 0x16:  # const-wide/16
            dst = (word >> 8) & 0xFF
            regs[dst] = _signed_16(struct.unpack_from("<H", insns, (pc + 1) * 2)[0])
            regs[dst + 1] = _UNKNOWN
        elif op == 0x17:  # const-wide/32
            dst = (word >> 8) & 0xFF
            regs[dst] = _signed_32(struct.unpack_from("<I", insns, (pc + 1) * 2)[0])
            regs[dst + 1] = _UNKNOWN
        elif op == 0x18:  # const-wide
            dst = (word >> 8) & 0xFF
            regs[dst] = _signed_64(struct.unpack_from("<Q", insns, (pc + 1) * 2)[0])
            regs[dst + 1] = _UNKNOWN
        elif op == 0x1A:  # const-string vAA, string@BBBB
            dst = (word >> 8) & 0xFF
            sidx = struct.unpack_from("<H", insns, (pc + 1) * 2)[0]
            regs[dst] = strings[sidx] if sidx < len(strings) else _UNKNOWN
        elif op == 0x1B:  # const-string/jumbo vAA, string@BBBBBBBB
            dst = (word >> 8) & 0xFF
            sidx = struct.unpack_from("<I", insns, (pc + 1) * 2)[0]
            regs[dst] = strings[sidx] if sidx < len(strings) else _UNKNOWN
        elif op == 0x01 or op == 0x07:  # move / move-object vA, vB
            dst = (word >> 8) & 0xF
            src = (word >> 12) & 0xF
            regs[dst] = regs.get(src, _UNKNOWN)
        elif op == 0x02 or op == 0x08:  # move/from16
            dst = (word >> 8) & 0xFF
            src = struct.unpack_from("<H", insns, (pc + 1) * 2)[0]
            regs[dst] = regs.get(src, _UNKNOWN)
        elif op == 0x03 or op == 0x09:  # move/16
            dst = struct.unpack_from("<H", insns, (pc + 1) * 2)[0]
            src = struct.unpack_from("<H", insns, (pc + 2) * 2)[0]
            regs[dst] = regs.get(src, _UNKNOWN)
        elif (
            op == 0x0A or op == 0x0C
        ):  # move-result / move-result-object / move-exception
            regs[(word >> 8) & 0xFF] = _UNKNOWN
        elif op == 0x0B:
            dst = (word >> 8) & 0xFF
            regs[dst] = _UNKNOWN
            regs[dst + 1] = _UNKNOWN
        elif op == 0x0D:
            regs[(word >> 8) & 0xFF] = _UNKNOWN
        elif 0x6E <= op <= 0x78 and op != 0x73:  # invoke-* / invoke-*/range
            midx = struct.unpack_from("<H", insns, (pc + 1) * 2)[0]
            if midx < len(methods):
                calls_seen += 1
                cls_desc, mname, proto_idx = methods[midx]
                if proto_idx < len(protos):
                    param_descs, ret_desc = protos[proto_idx]
                    cls_java = _java_type(cls_desc)
                    param_java = ",".join(_java_type(p) for p in param_descs)
                    sig = f"{cls_java}#{mname}({param_java})"
                    if len(call_sink) < max_calls and (
                        emit_call_filter is None or sig in emit_call_filter
                    ):
                        is_static = op in (0x71, 0x77)
                        inv_regs = _invoke_regs(op, insns, pc, insns_size)
                        r_idx = 0 if is_static else 1
                        resolved: list[tuple[int, int | str]] = []
                        for p_idx, p_desc in enumerate(param_descs):
                            if r_idx < len(inv_regs):
                                val = regs.get(inv_regs[r_idx], _UNKNOWN)
                                if isinstance(val, (int, str)) and not isinstance(
                                    val, bool
                                ):
                                    resolved.append((p_idx, val))
                            r_idx += 2 if _param_is_wide(p_desc) else 1
                        raw = f"{cls_desc}->{mname}({''.join(param_descs)}){ret_desc}"
                        call_sink.append(
                            DexCallEvent(
                                dex_name=dex_name,
                                dex_sha256=dex_sha256,
                                owner_class=owner_class,
                                owner_method=owner_method,
                                owner_descriptor=owner_descriptor,
                                offset_code_units=pc,
                                opcode=_opcode_name(op),
                                target_signature=sig,
                                target_raw=raw,
                                resolved_args=tuple(resolved),
                            )
                        )
        elif 0x52 <= op <= 0x6D:  # iget/iput/sget/sput
            fidx = struct.unpack_from("<H", insns, (pc + 1) * 2)[0]
            if fidx < len(fields):
                cls_desc, fname, _ftype = fields[fidx]
                cls_java = _java_type(cls_desc)
                sig = f"{cls_java}#{fname}"
                if 0x52 <= op <= 0x58 or 0x60 <= op <= 0x66:
                    # sget/iget clobbers destination register
                    dst = (word >> 8) & 0xFF if op >= 0x60 else (word >> 8) & 0xF
                    regs[dst] = _UNKNOWN
                    if op in (0x53, 0x61):
                        regs[dst + 1] = _UNKNOWN
                    fields_seen += 1
                    if len(field_sink) < max_fields and (
                        emit_field_filter is None or sig in emit_field_filter
                    ):
                        field_sink.append(
                            DexFieldEvent(
                                dex_name=dex_name,
                                dex_sha256=dex_sha256,
                                owner_class=owner_class,
                                owner_method=owner_method,
                                owner_descriptor=owner_descriptor,
                                offset_code_units=pc,
                                opcode=_opcode_name(op),
                                target_signature=sig,
                            )
                        )
        elif 0x1C <= op <= 0x26 or (0x44 <= op <= 0x4A):
            # Overwrites destination register with non-constant runtime value.
            regs[(word >> 8) & 0xFF] = _UNKNOWN
        elif (0x80 <= op <= 0x8F) or (0x90 <= op <= 0xAF) or (0xD0 <= op <= 0xE2):
            dst = (word >> 8) & 0xFF if op >= 0x90 else (word >> 8) & 0xF
            regs[dst] = _UNKNOWN
        elif op in (0x28, 0x29, 0x2A, 0x27, 0x0E, 0x0F, 0x10, 0x11):
            # Unconditional transfer / return / throw resets linear facts until next target.
            regs.clear()
        pc += width
    return calls_seen, fields_seen


def _opcode_name(op: int) -> str:
    names = {
        0x6E: "invoke-virtual",
        0x6F: "invoke-super",
        0x70: "invoke-direct",
        0x71: "invoke-static",
        0x72: "invoke-interface",
        0x74: "invoke-virtual/range",
        0x75: "invoke-super/range",
        0x76: "invoke-direct/range",
        0x77: "invoke-static/range",
        0x78: "invoke-interface/range",
        0x52: "iget",
        0x53: "iget-wide",
        0x54: "iget-object",
        0x55: "iget-boolean",
        0x56: "iget-byte",
        0x57: "iget-char",
        0x58: "iget-short",
        0x60: "sget",
        0x61: "sget-wide",
        0x62: "sget-object",
        0x63: "sget-boolean",
        0x64: "sget-byte",
        0x65: "sget-char",
        0x66: "sget-short",
    }
    return names.get(op, f"op-0x{op:02x}")


def scan_dex(
    data: bytes,
    dex_name: str,
    *,
    emit_call_filter: set[str] | None = None,
    emit_field_filter: set[str] | None = None,
    max_calls: int = 200_000,
    max_fields: int = 100_000,
    max_strings: int = 200_000,
) -> DexScanResult:
    """Parse one DEX file completely without retaining the full instruction AST in RAM."""
    dex_sha256 = hashlib.sha256(data).hexdigest()
    try:
        if len(data) < 112 or data[:4] != b"dex\n" or data[7:8] != b"\x00":
            raise ValueError("invalid DEX magic")
        version = data[4:7].decode("ascii", "strict")
        (
            string_ids_size,
            string_ids_off,
            type_ids_size,
            type_ids_off,
            proto_ids_size,
            proto_ids_off,
            field_ids_size,
            field_ids_off,
            method_ids_size,
            method_ids_off,
            class_defs_size,
            class_defs_off,
        ) = struct.unpack_from("<12I", data, 56)

        strings: list[str] = []
        for idx in range(string_ids_size):
            str_data_off = struct.unpack_from("<I", data, string_ids_off + idx * 4)[0]
            _utf16_len, pos = _read_uleb128(data, str_data_off)
            end = data.find(b"\x00", pos)
            if end < 0:
                strings.append("")
            else:
                strings.append(_decode_mutf8(data[pos:end]))

        types: list[str] = [
            strings[struct.unpack_from("<I", data, type_ids_off + idx * 4)[0]]
            for idx in range(type_ids_size)
        ]

        protos: list[tuple[tuple[str, ...], str]] = []
        for idx in range(proto_ids_size):
            _shorty, return_idx, params_off = struct.unpack_from(
                "<III", data, proto_ids_off + idx * 12
            )
            ret = types[return_idx] if return_idx < len(types) else ""
            if params_off and params_off + 4 <= len(data):
                count = struct.unpack_from("<I", data, params_off)[0]
                p_list = tuple(
                    types[struct.unpack_from("<H", data, params_off + 4 + i * 2)[0]]
                    for i in range(count)
                )
            else:
                p_list = ()
            protos.append((p_list, ret))

        fields: list[tuple[str, str, str]] = []
        for idx in range(field_ids_size):
            cls_idx, type_idx, name_idx = struct.unpack_from(
                "<HHI", data, field_ids_off + idx * 8
            )
            fields.append((types[cls_idx], strings[name_idx], types[type_idx]))

        methods: list[tuple[str, str, int]] = []
        for idx in range(method_ids_size):
            cls_idx, proto_idx, name_idx = struct.unpack_from(
                "<HHI", data, method_ids_off + idx * 8
            )
            methods.append((types[cls_idx], strings[name_idx], proto_idx))

        classes: list[str] = []
        call_events: list[DexCallEvent] = []
        field_events: list[DexFieldEvent] = []
        total_methods = 0
        total_calls = 0
        total_fields = 0

        for idx in range(class_defs_size):
            c_off = class_defs_off + idx * 32
            if c_off + 32 > len(data):
                break
            (
                cls_idx,
                _access,
                _super,
                _ifaces,
                _src,
                _ann,
                class_data_off,
                _static_vals,
            ) = struct.unpack_from("<8I", data, c_off)
            cls_desc = types[cls_idx] if cls_idx < len(types) else ""
            classes.append(cls_desc)
            if not class_data_off or class_data_off >= len(data):
                continue
            pos = class_data_off
            static_fields_n, pos = _read_uleb128(data, pos)
            instance_fields_n, pos = _read_uleb128(data, pos)
            direct_methods_n, pos = _read_uleb128(data, pos)
            virtual_methods_n, pos = _read_uleb128(data, pos)
            for _ in range(static_fields_n + instance_fields_n):
                _, pos = _read_uleb128(data, pos)
                _, pos = _read_uleb128(data, pos)
            for count in (direct_methods_n, virtual_methods_n):
                midx = 0
                for _ in range(count):
                    diff, pos = _read_uleb128(data, pos)
                    _mflags, pos = _read_uleb128(data, pos)
                    code_off, pos = _read_uleb128(data, pos)
                    midx += diff
                    total_methods += 1
                    if not code_off or midx >= len(methods):
                        continue
                    _mcls, mname, proto_idx = methods[midx]
                    if proto_idx < len(protos):
                        p_descs, ret_desc = protos[proto_idx]
                        mdesc = f"({''.join(p_descs)}){ret_desc}"
                    else:
                        mdesc = "()V"
                    c_seen, f_seen = _extract_method_events(
                        data=data,
                        code_off=code_off,
                        dex_name=dex_name,
                        dex_sha256=dex_sha256,
                        owner_class=cls_desc,
                        owner_method=mname,
                        owner_descriptor=mdesc,
                        strings=strings,
                        types=types,
                        protos=protos,
                        fields=fields,
                        methods=methods,
                        emit_call_filter=emit_call_filter,
                        emit_field_filter=emit_field_filter,
                        call_sink=call_events,
                        field_sink=field_events,
                        max_calls=max_calls,
                        max_fields=max_fields,
                    )
                    total_calls += c_seen
                    total_fields += f_seen

        exported_strings = tuple(
            (i, s) for i, s in enumerate(strings[:max_strings]) if s
        )
        return DexScanResult(
            stats=DexScanStats(
                dex_name=dex_name,
                dex_sha256=dex_sha256,
                dex_version=version,
                classes_count=len(classes),
                methods_count=total_methods,
                callsites_count=total_calls,
                field_refs_count=total_fields,
                strings_count=len(strings),
                complete=True,
            ),
            classes=tuple(classes),
            strings=exported_strings,
            calls=tuple(call_events),
            field_refs=tuple(field_events),
        )
    except (IndexError, ValueError, struct.error, UnicodeError) as exc:
        return DexScanResult(
            stats=DexScanStats(
                dex_name=dex_name,
                dex_sha256=dex_sha256,
                dex_version="unknown",
                classes_count=0,
                methods_count=0,
                callsites_count=0,
                field_refs_count=0,
                strings_count=0,
                complete=False,
                warning=f"{dex_name}: {type(exc).__name__}: {str(exc)[:240]}",
            ),
            classes=(),
            strings=(),
            calls=(),
            field_refs=(),
        )
