"""One verdict per file, from every engine.

  malicious   a signature rule or the blocklist matched: blocked and quarantined automatically
  suspicious  a "suspicious" rule, strong heuristics, Negative Selection together with heuristics, or
              a Clonal Selection memory detector (a variant of a threat seen before): the user decides
  clean       nothing matched, or the user allowed this exact file (by SHA-256)
"""
from __future__ import annotations

import os
import stat
from dataclasses import asdict, dataclass, field
from typing import Callable, Iterable, Iterator

from . import features as F
from .engines import heuristics
from .engines.nsa import NegativeSelection
from .engines.rules import RuleSet, sha256_file

HASH_LIMIT = 64 * 1024 * 1024


@dataclass
class Verdict:
    path: str
    level: str = "clean"          # clean | suspicious | malicious
    threat: str = ""
    engine: str = ""              # blocklist | rules | memory | heuristics | nsa | allowed
    score: float = 0.0
    reasons: list[str] = field(default_factory=list)
    sha256: str | None = None
    vector: list[float] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        d.pop("vector")
        return d


class Scanner:
    def __init__(self, rules: RuleSet, nsa: NegativeSelection | None = None,
                 allowed: Callable[[str], bool] = lambda sha: False, risky: tuple[str, ...] | None = None):
        self.rules, self.nsa, self.allowed, self.risky = rules, nsa, allowed, risky

    def scan(self, path: str, fd: int | None = None, hash_limit: int = HASH_LIMIT) -> Verdict:
        info = F.read(path, fd, self.risky)
        if info is None:
            return Verdict(path, reasons=["not a readable regular file"])
        sha = sha256_file(path, fd) if info.size <= hash_limit else None
        return self.judge(info, sha)

    def judge(self, info: F.FileInfo, sha: str | None) -> Verdict:
        v = Verdict(info.path, sha256=sha, vector=info.vector)
        if sha and self.allowed(sha):
            v.engine, v.reasons = "allowed", ["you allowed this file"]
            return v
        hits = self.rules.scan(info.path, info.data, info.size, sha)
        bad = [h for h in hits if h.severity == "malicious"]
        if bad:
            h = bad[0]
            v.level, v.threat, v.score = "malicious", h.rule, 1.0
            v.engine = "blocklist" if h.description == "file on the blocklist" else "rules"
            v.reasons = [h.description] + [f"matched: {e[:80]}" for e in h.evidence[:2]]
            return v
        executable = info.traits["binary"] or info.traits["script"] or info.traits["exec_flag"]
        h_score, why = heuristics.score(info) if executable else (0.0, [])
        n_score, memory = self.nsa.score(info.vector) if (self.nsa and executable) else (0.0, "")
        sus = [h for h in hits if h.severity == "suspicious"]
        if memory and n_score >= 0.3:
            v.level, v.threat, v.engine, v.score = "suspicious", f"Variant.{memory}", "memory", n_score
            v.reasons = [f"close to {memory}, a threat Phagos has seen before (clonal memory)"] + why
        elif sus:
            v.level, v.threat, v.engine, v.score = "suspicious", sus[0].rule, "rules", 0.7
            v.reasons = [sus[0].description] + [f"matched: {e[:80]}" for e in sus[0].evidence[:2]]
        elif h_score >= 0.6:
            v.level, v.threat, v.engine, v.score = "suspicious", "Heuristic.Suspicious", "heuristics", h_score
            v.reasons = why
        elif n_score >= 0.4 and h_score >= 0.3:
            v.level, v.threat, v.engine, v.score = "suspicious", "Anomaly.NonSelf", "nsa", (n_score + h_score) / 2
            v.reasons = ["unlike any program this computer normally has (negative selection)"] + why
        else:
            v.score = max(h_score, n_score) * 0.5
        return v


def _skipped(path: str, skip: tuple[str, ...]) -> bool:
    p = os.path.normcase(path)
    return any(p == s or p.startswith(s.rstrip("\\/") + os.sep) for s in skip)


def walk(targets: Iterable[str], skip: Iterable[str] = (), max_size: int = 256 * 1024 * 1024) -> Iterator[str]:
    """Regular files under the targets (and the targets that are files), never following links."""
    skip = tuple(os.path.normcase(s) for s in skip)
    for t in targets:
        try:
            st = os.lstat(t)
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode):
            if st.st_size <= max_size and not _skipped(t, skip):
                yield t
            continue
        if not stat.S_ISDIR(st.st_mode) or _skipped(t, skip):
            continue
        for root, dirs, files in os.walk(t, followlinks=False):
            dirs[:] = [d for d in dirs if not _skipped(os.path.join(root, d), skip)]
            for f in files:
                fp = os.path.join(root, f)
                try:
                    st = os.lstat(fp)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode) and st.st_size <= max_size:
                    yield fp
