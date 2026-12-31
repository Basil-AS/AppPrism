"""Pure-Python ELF (.so) inspector, cross-platform framework detector, and asset scanner."""

from __future__ import annotations

import re
import struct
import zipfile
from dataclasses import dataclass

_ELF_MAGIC = b"\x7fELF"
_SHT_STRTAB = 3
_SHT_DYNSYM = 11
_PT_DYNAMIC = 2
_PT_GNU_STACK = 0x6474E551
_PT_GNU_RELRO = 0x6474E552
_DT_FLAGS = 30
_DT_FLAGS_1 = 0x6FFFFFFB
_DF_BIND_NOW = 0x8
_DF_1_NOW = 0x1
_DF_1_PIE = 0x08000000
_PF_X = 0x1

_URL_RE = re.compile(rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,256}")
_INTERESTING_MARKERS = (
    b"frida",
    b"xposed",
    b"substrate",
    b"magisk",
    b"/system/xbin/su",
    b"/system/bin/su",
    b"/proc/self/maps",
    b"tun0",
    b"wg0",
    b"ppp0",
    b"libhook",
    b"ptrace",
    b"ro.debuggable",
    b"ro.kernel.qemu",
)
_INTERESTING_IMPORTS = {
    "ptrace",
    "dlopen",
    "dlsym",
    "getaddrinfo",
    "connect",
    "socket",
    "SSL_CTX_new",
    "SSL_write",
    "SSL_read",
    "__system_property_get",
    "fork",
    "execve",
    "system",
    "popen",
    "mmap",
    "mprotect",
}
_TEXT_ASSET_SUFFIXES = (
    ".json",
    ".xml",
    ".txt",
    ".properties",
    ".conf",
    ".ini",
    ".js",
    ".cfg",
)
_MAX_ELF_BYTES = 64 * 1024 * 1024
_MAX_ASSET_BYTES = 4 * 1024 * 1024
_MAX_STRING_SCAN_BYTES = 8 * 1024 * 1024
_MAX_NATIVE_LIBS = 200
_MAX_SYMBOLS = 2000


@dataclass(frozen=True, slots=True)
class NativeLibraryInfo:
    path: str
    abi: str
    sha256: str
    size: int
    elf_class: int  # 32 or 64
    is_pie: bool
    nx_enabled: bool
    relro: str  # full | partial | none
    jni_exports: tuple[str, ...]
    notable_imports: tuple[str, ...]
    markers: tuple[str, ...]
    urls: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class NativeInventory:
    libraries: tuple[NativeLibraryInfo, ...]
    frameworks: tuple[str, ...]
    abis: tuple[str, ...]
    asset_urls: tuple[str, ...]


def _read_cstr(table: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(table):
        return ""
    end = table.find(b"\x00", offset, offset + 512)
    if end < 0:
        end = min(len(table), offset + 512)
    return table[offset:end].decode("utf-8", "replace")


def inspect_elf(
    data: bytes, path: str, abi: str, sha256: str
) -> NativeLibraryInfo | None:
    """Parse ELF32/ELF64 headers, dynamic symbols, hardening flags, and markers."""
    if len(data) < 52 or data[:4] != _ELF_MAGIC:
        return None
    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return None
    endian = "<" if ei_data == 1 else ">"
    is_64 = ei_class == 2

    try:
        if is_64:
            if len(data) < 64:
                return None
            e_type = struct.unpack_from(f"{endian}H", data, 16)[0]
            e_phoff, e_shoff = struct.unpack_from(f"{endian}QQ", data, 32)
            e_phentsize, e_phnum, e_shentsize, e_shnum, _e_shstrndx = (
                struct.unpack_from(f"{endian}HHHHH", data, 54)
            )
        else:
            e_type = struct.unpack_from(f"{endian}H", data, 16)[0]
            e_phoff, e_shoff = struct.unpack_from(f"{endian}II", data, 28)
            e_phentsize, e_phnum, e_shentsize, e_shnum, _e_shstrndx = (
                struct.unpack_from(f"{endian}HHHHH", data, 42)
            )
    except struct.error:
        return None

    is_pie = e_type == 3  # ET_DYN shared object / PIE
    nx_enabled = True
    has_relro = False
    bind_now = False
    dyn_off = 0
    dyn_size = 0

    for idx in range(min(e_phnum, 64)):
        off = e_phoff + idx * e_phentsize
        if off + e_phentsize > len(data):
            break
        try:
            if is_64:
                p_type, p_flags, p_offset, _vaddr, _paddr, p_filesz = (
                    struct.unpack_from(f"{endian}IIQQQQ", data, off)
                )
            else:
                p_type, p_offset, _vaddr, _paddr, p_filesz, _memsz, p_flags = (
                    struct.unpack_from(f"{endian}IIIIIII", data, off)
                )
        except struct.error:
            break
        if p_type == _PT_GNU_STACK:
            nx_enabled = not bool(p_flags & _PF_X)
        elif p_type == _PT_GNU_RELRO:
            has_relro = True
        elif p_type == _PT_DYNAMIC:
            dyn_off, dyn_size = p_offset, p_filesz

    if dyn_off and dyn_size and dyn_off + dyn_size <= len(data):
        entry_size = 16 if is_64 else 8
        fmt = f"{endian}qQ" if is_64 else f"{endian}iI"
        for off in range(dyn_off, dyn_off + min(dyn_size, 65536), entry_size):
            if off + entry_size > len(data):
                break
            tag, val = struct.unpack_from(fmt, data, off)
            if tag == 0:
                break
            if tag == _DT_FLAGS and (val & _DF_BIND_NOW):
                bind_now = True
            elif tag == _DT_FLAGS_1:
                if val & _DF_1_NOW:
                    bind_now = True
                if val & _DF_1_PIE:
                    is_pie = True

    relro = "full" if (has_relro and bind_now) else ("partial" if has_relro else "none")

    sections: list[tuple[int, int, int, int, int]] = []
    if e_shoff and e_shentsize >= (64 if is_64 else 40):
        for idx in range(min(e_shnum, 256)):
            off = e_shoff + idx * e_shentsize
            if off + e_shentsize > len(data):
                break
            try:
                if is_64:
                    (
                        _name,
                        sh_type,
                        _flags,
                        _addr,
                        sh_offset,
                        sh_size,
                        sh_link,
                        _info,
                        _align,
                        sh_entsize,
                    ) = struct.unpack_from(f"{endian}IIQQQQIIQQ", data, off)
                else:
                    (
                        _name,
                        sh_type,
                        _flags,
                        _addr,
                        sh_offset,
                        sh_size,
                        sh_link,
                        _info,
                        _align,
                        sh_entsize,
                    ) = struct.unpack_from(f"{endian}IIIIIIIIII", data, off)
                sections.append((sh_type, sh_offset, sh_size, sh_link, sh_entsize))
            except struct.error:
                break

    jni_exports: set[str] = set()
    notable_imports: set[str] = set()
    for sh_type, sh_offset, sh_size, sh_link, sh_entsize in sections:
        if sh_type != _SHT_DYNSYM or not sh_entsize:
            continue
        if not (0 <= sh_link < len(sections)):
            continue
        str_type, str_off, str_size, _l, _e = sections[sh_link]
        if str_type != _SHT_STRTAB or str_off + str_size > len(data):
            continue
        if sh_offset + sh_size > len(data):
            continue
        strtab = data[str_off : str_off + str_size]
        sym_count = min(sh_size // sh_entsize, 50_000)
        for idx in range(sym_count):
            soff = sh_offset + idx * sh_entsize
            try:
                if is_64 and sh_entsize >= 24:
                    st_name, _st_info, _other, st_shndx = struct.unpack_from(
                        f"{endian}IBBH", data, soff
                    )
                elif not is_64 and sh_entsize >= 16:
                    st_name, _val, _sz, _st_info, _other, st_shndx = struct.unpack_from(
                        f"{endian}IIIBBH", data, soff
                    )
                else:
                    break
            except struct.error:
                break
            if not st_name:
                continue
            sym = _read_cstr(strtab, st_name)
            if not sym:
                continue
            if st_shndx != 0 and (sym.startswith("Java_") or sym == "JNI_OnLoad"):
                if len(jni_exports) < _MAX_SYMBOLS:
                    jni_exports.add(sym)
            elif st_shndx == 0 and sym in _INTERESTING_IMPORTS:
                notable_imports.add(sym)

    scan_slice = data[:_MAX_STRING_SCAN_BYTES]
    lower_slice = scan_slice.lower()
    markers = tuple(
        sorted(
            marker.decode("ascii")
            for marker in _INTERESTING_MARKERS
            if marker in lower_slice
        )
    )
    urls = tuple(
        sorted(
            {
                match.decode("ascii", "ignore")
                for match in _URL_RE.findall(scan_slice)[:200]
            }
        )
    )

    return NativeLibraryInfo(
        path=path,
        abi=abi,
        sha256=sha256,
        size=len(data),
        elf_class=64 if is_64 else 32,
        is_pie=is_pie,
        nx_enabled=nx_enabled,
        relro=relro,
        jni_exports=tuple(sorted(jni_exports)),
        notable_imports=tuple(sorted(notable_imports)),
        markers=markers,
        urls=urls,
    )


def detect_frameworks(names: set[str]) -> tuple[str, ...]:
    """Identify cross-platform Android app runtimes from archive member paths."""
    found: set[str] = set()
    lower = {name.lower() for name in names}
    if any(n.endswith(("/libflutter.so", "/libapp.so")) for n in lower):
        found.add("flutter")
    if any(
        n.endswith(("/libreactnativejni.so", "/libhermes.so"))
        or n == "assets/index.android.bundle"
        for n in lower
    ):
        found.add("react_native")
    if any(n.endswith(("/libil2cpp.so", "/libunity.so")) for n in lower):
        found.add("unity")
    if any(n.endswith(("/libmonodroid.so", "/libmonosgen-2.0.so")) for n in lower):
        found.add("xamarin_maui")
    if any(n.startswith(("assets/www/", "assets/public/")) for n in lower):
        found.add("cordova_capacitor")
    if any(n.endswith("/libgodot_android.so") for n in lower):
        found.add("godot")
    if any(n.endswith("/libndk_translation.so") for n in lower):
        found.add("ndk_translation")
    return tuple(sorted(found))


def scan_native_and_assets(archive: zipfile.ZipFile) -> NativeInventory:
    """Inspect ELF libraries, frameworks, and textual assets in an open APK ZipFile."""
    import hashlib

    infos = archive.infolist()
    names = {info.filename for info in infos if not info.is_dir()}
    frameworks = detect_frameworks(names)
    libraries: list[NativeLibraryInfo] = []
    abis: set[str] = set()
    asset_urls: set[str] = set()

    for info in sorted(infos, key=lambda item: item.filename):
        if info.is_dir():
            continue
        parts = info.filename.split("/")
        if (
            len(parts) >= 3
            and parts[0] == "lib"
            and info.filename.endswith(".so")
            and len(libraries) < _MAX_NATIVE_LIBS
            and info.file_size <= _MAX_ELF_BYTES
        ):
            abi = parts[1]
            abis.add(abi)
            try:
                raw = archive.read(info)
            except (OSError, zipfile.BadZipFile, RuntimeError):
                continue
            digest = hashlib.sha256(raw).hexdigest()
            parsed = inspect_elf(raw, info.filename, abi, digest)
            if parsed is not None:
                libraries.append(parsed)
        elif (
            info.filename.startswith("assets/")
            and info.filename.lower().endswith(_TEXT_ASSET_SUFFIXES)
            and info.file_size <= _MAX_ASSET_BYTES
            and len(asset_urls) < 500
        ):
            try:
                raw = archive.read(info)
            except (OSError, zipfile.BadZipFile, RuntimeError):
                continue
            for match in _URL_RE.findall(raw)[:100]:
                asset_urls.add(match.decode("ascii", "ignore"))

    return NativeInventory(
        libraries=tuple(libraries),
        frameworks=frameworks,
        abis=tuple(sorted(abis)),
        asset_urls=tuple(sorted(asset_urls)[:500]),
    )
