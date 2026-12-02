"""The operating system under Phagos: Linux, Windows or macOS (see base.Platform)."""
from __future__ import annotations

import sys

from .base import Home, Peer, Platform, Proc


def current(**kw) -> Platform:
    if sys.platform == "win32":
        from .windows import Windows
        return Windows(**kw)
    if sys.platform == "darwin":
        from .macos import MacOS
        return MacOS(**kw)
    from .linux import Linux
    return Linux(**kw)


__all__ = ["Home", "Peer", "Platform", "Proc", "current"]
