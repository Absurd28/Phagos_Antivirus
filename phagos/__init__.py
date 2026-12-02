"""Phagos: an antivirus designed like an immune system, for Windows, macOS and Linux.

Named after the phagocyte, the white blood cell that finds and eats invaders. Engines:
  rules       in-house signature rules (text, hex and regex patterns) and a SHA-256 blocklist
  heuristics  static traits of programs and scripts
  nsa         Negative Selection: detectors for "non-self" learned from this computer's own programs
  clonal      Clonal Selection: detectors that caught a threat multiply and adapt to its variants
  dca         Dendritic Cell Algorithm (Danger Theory): processes judged by danger and safe signals
It began as AIRUX's antivirus (github.com/Absurd28/AIRUX_OS) and runs here as a system service.
"""
__version__ = "0.1.0"
