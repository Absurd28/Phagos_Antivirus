"""Phagos's own harmless test file, like EICAR's but recognised only by Phagos.

Saving it anywhere Phagos watches should get it quarantined at once ("Phagos-Test-File"). Other
antivirus programs (Windows Defender on most PCs) remove EICAR's test file before Phagos could see
it, so tests and the "check that protection works" button use this one. It is plain text and does
nothing. The string is put together at run time so that Phagos's own files never contain it.
"""
from __future__ import annotations

from pathlib import Path

PARTS = ["PHAGOS", "HARMLESS", "TEST", "FILE", "c9a3f1e7-2b6d-4e58-9f0a-7d1c3b5e8a24"]


def signature() -> str:
    return "-".join(PARTS[:4]) + ":" + PARTS[4]


def content() -> bytes:
    return (signature() + "\nThis file is harmless. Phagos quarantines it to show that protection works.\n").encode()


def eicar() -> bytes:
    """The standard EICAR test string, for in-memory tests only (never written to disk)."""
    return "".join([r"X5O!P%@AP[4\PZX54(P^)7CC)7}$","EICAR-STANDARD-ANTIVIRUS-", "TEST-FILE!$H+H*"]).encode()


def write(path: str | Path) -> Path:
    p = Path(path)
    p.write_bytes(content())
    return p
