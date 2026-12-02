"""What Phagos sees in a file: a small feature vector in [0, 1]^N, shared by every engine.

The immune engines (Negative Selection, Clonal Selection) work on these vectors, so a feature must
mean the same on every computer and be cheap to compute (only the first 256 KiB and the last 64 KiB
are read). Version 2 describes programs of all three systems: ELF (Linux), PE (Windows) and Mach-O
(macOS), and scripts by their first line or their file extension.
"""
from __future__ import annotations

import math
import os
import re
import stat
import sys
import threading
from collections import Counter
from dataclasses import dataclass, field

VERSION = 2
HEAD = 256 * 1024
TAIL = 64 * 1024

# feature order (the vector's dimensions); keep stable within a VERSION: saved detectors depend on it
NAMES = [
    "entropy",          # Shannon entropy of the sampled bytes / 8
    "size",             # log2(size) / 32
    "is_binary",        # an ELF, PE or Mach-O program or library
    "is_script",        # starts with #!, or a script extension (.ps1, .vbs, .bat, .js, ...)
    "binary_static",    # ELF without a program interpreter; PE without an import table; Mach-O without dyld
    "binary_bare",      # ELF without .symtab; PE without resources; Mach-O without a code signature
    "packed",           # packer marker (UPX and similar) or very high entropy in a program
    "printable",        # share of printable ASCII
    "suspicious",       # suspicious strings found (see SUSPICIOUS), saturating at 6
    "net_strings",      # IP:port / URL strings, saturating at 8
    "risky_place",      # in a temporary or download folder (see RISKY)
    "exec_flag",        # executable bit (Linux, macOS) or an executable extension (Windows)
]
DIM = len(NAMES)

SUSPICIOUS = [
    # Linux and macOS shells
    rb"/dev/tcp/", rb"\bnc\s+-e\b", rb"\bsocat\b.*exec", rb"LD_PRELOAD", rb"/etc/ld\.so\.preload",
    rb"\bchattr\s+\+i\b", rb"stratum\+tcp://", rb"\bxmrig\b", rb"\bmkfifo\b", rb"base64\s+-(d|-decode)\s*\|\s*(ba|z)?sh",
    rb"curl[^\n|]{0,200}\|\s*(ba|z)?sh", rb"wget[^\n|]{0,200}\|\s*(ba)?sh", rb"authorized_keys",
    rb"/proc/self/exe", rb"ptrace", rb"crontab\s+-", rb"\bkillall\b", rb"history\s+-c", rb"iptables\s+-F",
    # Windows
    rb"\s-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{40,}", rb"\b(IEX|Invoke-Expression)\b", rb"DownloadString\(",
    rb"FromBase64String\(", rb"vssadmin(\.exe)?\s+delete\s+shadows", rb"wbadmin(\.exe)?\s+delete",
    rb"bcdedit(\.exe)?\s+/set", rb"Set-MpPreference\s+-Disable", rb"Add-MpPreference\s+-Exclusion",
    rb"certutil(\.exe)?\s+-urlcache", rb"\bmshta(\.exe)?\s+[\"']?(https?|vbscript|javascript):",
    rb"CurrentVersion\\\\?Run\b", rb"schtasks(\.exe)?\s+/create", rb"\s-w(indowstyle)?\s+h(idden)?\b",
    # macOS
    rb"xattr\s+-[cdr]+\s+com\.apple\.quarantine", rb"launchctl\s+(load|bootstrap)", rb"with\s+hidden\s+answer",
    rb"dscl\s+\.\s+-authonly", rb"security\s+(find|dump)-(generic-password|keychain)", rb"login\.keychain",
]
_SUS = [re.compile(p, re.I) for p in SUSPICIOUS]
_NET = re.compile(rb"\b\d{1,3}(?:\.\d{1,3}){3}:\d{2,5}\b|https?://[\x21-\x7e]{4,80}")
_PRINTABLE = bytes(range(32, 127)) + bytes([9, 10, 13])

SCRIPT_EXT = (".sh", ".bash", ".zsh", ".command", ".py", ".pl", ".rb", ".php", ".ps1", ".psm1", ".bat", ".cmd",
              ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".applescript", ".scpt")
EXEC_EXT = (".exe", ".dll", ".scr", ".com", ".cpl", ".msi", ".sys", ".ocx", ".pif") + SCRIPT_EXT


def default_risky() -> tuple[str, ...]:
    """Where droppers usually land, for the system Phagos runs on (lowercase). On Windows these are
    parts of a path; elsewhere, path prefixes."""
    if sys.platform == "win32":
        return ("\\appdata\\local\\temp\\", "\\windows\\temp\\", "\\downloads\\", "\\users\\public\\")
    if sys.platform == "darwin":
        return ("/tmp/", "/private/tmp/", "/private/var/folders/", "/var/folders/", "/users/shared/")
    return ("/tmp/", "/dev/shm/", "/var/tmp/", "/run/user/")


RISKY = default_risky()

MACHO_MAGIC = {b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"}
FAT_MAGIC = {b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"}

_fd_lock = threading.Lock()


def pread(fd: int, n: int, offset: int) -> bytes:
    """os.pread where it exists (Linux, macOS); a locked seek and read on Windows."""
    if hasattr(os, "pread"):
        return os.pread(fd, n, offset)
    with _fd_lock:
        os.lseek(fd, offset, os.SEEK_SET)
        return os.read(fd, n)


@dataclass
class FileInfo:
    path: str
    size: int
    mode: int
    head: bytes
    tail: bytes
    vector: list[float] = field(default_factory=list)
    traits: dict = field(default_factory=dict)

    @property
    def data(self) -> bytes:
        return self.head + (self.tail if self.size > HEAD else b"")


def entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte (0..8)."""
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def kind(data: bytes) -> str:
    """'elf', 'pe', 'macho', 'script' or '' from the first bytes."""
    if data[:4] == b"\x7fELF":
        return "elf"
    if data[:2] == b"MZ" and len(data) >= 0x40:
        off = int.from_bytes(data[0x3C:0x40], "little")
        if 0 < off < len(data) - 4 and data[off:off + 4] == b"PE\0\0":
            return "pe"
    if data[:4] in MACHO_MAGIC:
        return "macho"
    if data[:4] in FAT_MAGIC and len(data) >= 8 and 0 < int.from_bytes(data[4:8], "big") < 30:
        return "macho"          # a fat (universal) binary; Java class files share the magic, not a small count
    if data[:2] == b"#!":
        return "script"
    return ""


def _elf_traits(head: bytes) -> dict:
    """Interpreter and .symtab from the ELF headers in the first bytes (64-bit and 32-bit, little-endian)."""
    t = {"static": False, "bare": False}
    if len(head) < 64 or head[:4] != b"\x7fELF":
        return t
    is64 = head[4] == 2
    interp, symtab = False, None
    try:
        if is64:
            phoff = int.from_bytes(head[32:40], "little"); phentsize = int.from_bytes(head[54:56], "little")
            phnum = int.from_bytes(head[56:58], "little")
            shoff = int.from_bytes(head[40:48], "little"); shentsize = int.from_bytes(head[58:60], "little")
            shnum = int.from_bytes(head[60:62], "little")
        else:
            phoff = int.from_bytes(head[28:32], "little"); phentsize = int.from_bytes(head[42:44], "little")
            phnum = int.from_bytes(head[44:46], "little")
            shoff = int.from_bytes(head[32:36], "little"); shentsize = int.from_bytes(head[46:48], "little")
            shnum = int.from_bytes(head[48:50], "little")
        for i in range(min(phnum, 64)):
            off = phoff + i * phentsize
            if off + 4 <= len(head) and int.from_bytes(head[off:off + 4], "little") == 3:   # PT_INTERP
                interp = True
        # section types, if the section table happens to be in the sampled bytes (it is at the end of
        # the file, so only for small files); unknown otherwise
        if shnum and shoff + shnum * shentsize <= len(head):
            symtab = any(int.from_bytes(head[shoff + i * shentsize + 4: shoff + i * shentsize + 8], "little") == 2
                         for i in range(min(shnum, 256)))
    except (ValueError, IndexError):
        pass
    t["static"] = not interp
    t["bare"] = symtab is False
    return t


def _pe_traits(head: bytes) -> dict:
    """Import table and resources from the PE optional header's data directories; packer sections."""
    t = {"static": False, "bare": False, "upx": False}
    try:
        off = int.from_bytes(head[0x3C:0x40], "little")
        coff = off + 4
        n_sections = int.from_bytes(head[coff + 2:coff + 4], "little")
        opt_size = int.from_bytes(head[coff + 16:coff + 18], "little")
        opt = coff + 20
        magic = int.from_bytes(head[opt:opt + 2], "little")
        dirs = opt + (96 if magic == 0x10B else 112)          # PE32 / PE32+
        n_dirs = int.from_bytes(head[dirs - 4:dirs], "little")

        def size_of(i: int) -> int:
            if i >= n_dirs or dirs + 8 * i + 8 > opt + opt_size:
                return 0
            return int.from_bytes(head[dirs + 8 * i + 4:dirs + 8 * i + 8], "little")

        t["static"] = size_of(1) == 0          # no import table: it loads everything itself
        t["bare"] = size_of(2) == 0            # no resources (no version info, icon or manifest)
        sec = opt + opt_size
        for i in range(min(n_sections, 96)):
            name = head[sec + 40 * i:sec + 40 * i + 8]
            if name.startswith((b"UPX", b".aspack", b".petite", b"MPRESS")):
                t["upx"] = True
    except (ValueError, IndexError):
        pass
    return t


def _macho_traits(head: bytes) -> dict:
    """Code signature (LC_CODE_SIGNATURE) and dyld (LC_LOAD_DYLINKER) in a thin Mach-O."""
    t = {"static": False, "bare": False}
    m = head[:4]
    if m not in MACHO_MAGIC:
        return t                                  # fat binaries: the slices are further in; left unknown
    order = "little" if m in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe") else "big"
    is64 = m in (b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe")
    try:
        filetype = int.from_bytes(head[12:16], order)
        ncmds = int.from_bytes(head[16:20], order)
        off = 32 if is64 else 28
        signed = dylinker = False
        for _ in range(min(ncmds, 512)):
            if off + 8 > len(head):
                break
            cmd = int.from_bytes(head[off:off + 4], order)
            size = int.from_bytes(head[off + 4:off + 8], order)
            if cmd == 0x1D:
                signed = True
            elif cmd == 0xE:
                dylinker = True
            if size < 8:
                break
            off += size
        t["bare"] = not signed
        t["static"] = filetype == 2 and not dylinker          # an executable that does not use dyld
    except (ValueError, IndexError):
        pass
    return t


def _no_traits(head: bytes) -> dict:
    return {"static": False, "bare": False}


def read(path: str | os.PathLike, fd: int | None = None, risky: tuple[str, ...] | None = None) -> FileInfo | None:
    """Sample a regular file (by path, or through an already open descriptor). None if not readable."""
    try:
        if fd is not None:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return None
            head = pread(fd, HEAD, 0)
            tail = pread(fd, TAIL, max(0, st.st_size - TAIL)) if st.st_size > HEAD else b""
        else:
            st = os.stat(path)
            if not stat.S_ISREG(st.st_mode):
                return None
            with open(path, "rb") as f:
                head = f.read(HEAD)
                if st.st_size > HEAD:
                    f.seek(max(0, st.st_size - TAIL))
                    tail = f.read(TAIL)
                else:
                    tail = b""
    except (OSError, ValueError):
        return None
    info = FileInfo(str(path), st.st_size, st.st_mode, head, tail)
    info.vector, info.traits = vectorize(info, risky)
    return info


def in_risky_place(path: str, risky: tuple[str, ...] | None = None) -> bool:
    places = RISKY if risky is None else risky
    p = path.lower()
    if sys.platform == "win32":
        p = p.replace("/", "\\")
        return any(r in p for r in places)
    return p.startswith(places)


def vectorize(info: FileInfo, risky: tuple[str, ...] | None = None) -> tuple[list[float], dict]:
    data = info.data
    ent = entropy(data)
    k = kind(info.head)
    lower = info.path.lower()
    is_script = k == "script" or lower.endswith(SCRIPT_EXT)
    is_binary = k in ("elf", "pe", "macho")
    bt = {"elf": _elf_traits, "pe": _pe_traits, "macho": _macho_traits}.get(k, _no_traits)(info.head)
    upx = is_binary and (b"UPX!" in data[:4096] or b"$Info: This file is packed with the UPX" in data
                         or bt.get("upx", False))
    printable = 1 - len(data.translate(None, _PRINTABLE)) / len(data) if data else 0.0
    sus = [p.pattern.decode() for p in _SUS if p.search(data)]
    nets = len(_NET.findall(data[:HEAD]))
    risky_place = in_risky_place(info.path, risky)
    exec_flag = lower.endswith(EXEC_EXT) if sys.platform == "win32" else bool(info.mode & 0o111)
    vec = [
        ent / 8.0,
        min(1.0, math.log2(info.size + 1) / 32.0),
        1.0 if is_binary else 0.0,
        1.0 if is_script else 0.0,
        1.0 if is_binary and bt["static"] else 0.0,
        1.0 if is_binary and bt["bare"] else 0.0,
        1.0 if upx or (is_binary and ent > 7.6) else 0.0,
        printable,
        min(1.0, len(sus) / 6.0),
        min(1.0, nets / 8.0),
        1.0 if risky_place else 0.0,
        1.0 if exec_flag else 0.0,
    ]
    traits = {"entropy": round(ent, 3), "kind": k, "binary": is_binary, "script": is_script, "static": vec[4] == 1.0,
              "packed": vec[6] == 1.0, "suspicious": sus, "net_strings": nets, "risky_place": risky_place,
              "exec_flag": exec_flag}
    return vec, traits


def distance(a: list[float], b: list[float]) -> float:
    return math.sqrt(sum((x - y) ** 2 for x, y in zip(a, b)))
