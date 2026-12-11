# Phagos

**An antivirus designed like an immune system, for Windows, macOS and Linux.**

Phagos (from *phagocyte*, the white blood cell that finds and eats invaders) began as the
antivirus of [AIRUX](https://github.com/Absurd28/AIRUX_OS) and now runs on any PC. It is free and
open source (MIT).

Download: **[bytedock.pages.dev/software/phagos](https://bytedock.pages.dev/software/phagos/)** or the
[GitHub releases](https://github.com/Absurd28/Phagos_Antivirus/releases).

## How it finds threats

| Engine | Idea | What it does in Phagos |
| --- | --- | --- |
| Signatures | — | In-house rules (text, hex and regex patterns, with conditions, file types and path globs) and a SHA-256 blocklist: reverse shells, ransomware's backup wiping, download-and-run droppers, Defender tampering, password-stealing scripts, web shells, miners. No third-party database. |
| Heuristics | — | Static traits of programs and scripts: packed, self-contained with network addresses, suspicious commands, in a temporary or download folder. |
| Negative Selection | The thymus deletes T cells that react to the body's own cells | Learns "self" from the programs this computer already has (ELF, PE or Mach-O, and scripts), then generates detectors that cover only what is unlike them. Alone it never blocks: it only adds weight to the heuristics. |
| Clonal Selection | B cells that bind an invader multiply and mutate; the best become memory cells | A confirmed threat clones and mutates the nearest detectors; the best clone that still avoids self becomes a memory detector, so variants are recognised. |
| Dendritic Cell Algorithm | Danger Theory: react to damage, not to the unfamiliar | Each process gets danger signals (mass rewrites of your files with random-looking data, write bursts, new connections), "sure sign" signals (a decoy file touched, a signature hit) and safe signals (a signed or packaged program). A process judged dangerous is **paused until you decide**: stop it, stop and quarantine it, or allow it. |

**Response policy:** known malware is quarantined automatically; a suspicious program is paused when
it starts and you decide; a process acting like ransomware is paused and you decide. Decoy files
in Documents, Pictures, Desktop and Downloads catch encryption at once.

## What each system's version can and cannot do

| | Linux | Windows | macOS |
| --- | --- | --- | --- |
| Runs as | systemd service (root) | Windows service (LocalSystem) | LaunchDaemon (root) |
| Files scanned | when written (fanotify) | right after they are written (ReadDirectoryChangesW) | right after they are written (FSEvents) |
| A malicious program | **blocked before it starts** | **stopped right after it starts** (about 1 s) | **stopped right after it starts** (about 1 s) |
| Which process wrote a file | named by the kernel | charged to the process whose write counter grew most | the same, from `proc_pid_rusage` |
| Ransomware-like behaviour | paused, you decide | paused, you decide | paused, you decide |
| Needs | — | admin rights to install | admin rights to install, and **Full Disk Access** |

Why the difference: blocking a program *before* it starts needs a kernel hook. Linux offers one to
ordinary root services (fanotify). Windows needs a kernel-mode minifilter driver and macOS needs
Apple's Endpoint Security entitlement, which Apple grants only to approved developers. Phagos
writes no drivers and has no such entitlement, so on those two it reacts within about a second
instead. It never claims more.

Phagos does **not** protect against malware that already runs as an administrator or in the kernel,
and its signatures are in-house rules, not a database of millions of known samples: it misses most
specific known malware that a commercial or ClamAV database would name. No detection rate has been
measured, and it is not certified by any testing lab. See [KNOWN_ISSUES.md](KNOWN_ISSUES.md).

## Install

The downloads are **not code-signed** (signing certificates cost money). Your system will warn you;
check the file's SHA-256 against `SHA256SUMS` from the same release first.

**Windows 10/11 (64-bit):** run `Phagos-<version>-windows-x64-setup.exe`. If SmartScreen says
"Windows protected your PC", click **More info → Run anyway**. Approve the administrator prompt.
Phagos Security is in the Start menu. On PCs where **Smart App Control** is on, Windows may block an
unsigned program outright, with no "Run anyway"; Phagos cannot be installed there until it is signed.

**macOS 11+:** pick the file for your Mac (Apple menu → About This Mac: "Apple M…" is `arm64`, "Intel"
is `x86_64`). Open the `.pkg`; macOS says it cannot check it. Open **System Settings → Privacy &
Security**, click **Open Anyway** next to the message about Phagos, and run the installer. Then, in
**Privacy & Security → Full Disk Access**, turn on **Phagos**: without it Phagos cannot read your
Desktop, Documents and Downloads. To remove it: `sudo /Applications/Phagos.app/Contents/Resources/uninstall.sh`.

**Debian, Ubuntu, Mint (64-bit):** `sudo apt install ./phagos-antivirus_<version>_amd64.deb`.
Remove with `sudo apt remove phagos-antivirus` (`purge` also deletes the history and quarantine).

**Other Linux (64-bit, glibc 2.36+):** `chmod +x Phagos-<version>-x86_64.AppImage`, then
`sudo ./Phagos-<version>-x86_64.AppImage install-service`. Remove with
`sudo /opt/phagos/Phagos.AppImage uninstall-service`.

On AIRUX, Phagos is already built in; you do not need these.

**Check that it works:** in Phagos Security, Home → *Save a harmless test file* (or
`phagos test-file`). Phagos should move it into quarantine within seconds. The test file is plain
text that only Phagos recognises; Windows Defender would delete the usual EICAR test file first.

## Use

- **Phagos Security** (the window): status, scans, quarantine, history, allowed files, settings.
  Restoring a file, allowing one and turning protection off ask for an administrator.
- **Command line:** `phagos status`, `phagos scan [--quick|--full|PATH]`, `phagos history`,
  `phagos quarantine [list|restore ID|delete ID]`, `phagos allowed`, `phagos realtime on|off`,
  `phagos test-file`.
- Your own rules: put `*.toml` rule files or `*.sha256` blocklists in the state folder's `rules.d`
  (`/var/lib/phagos`, `C:\ProgramData\Phagos`, `/Library/Application Support/Phagos`) and restart the
  service. The rule format is described in [`phagos/core/engines/rules.py`](phagos/core/engines/rules.py).

## Build and test

```sh
python -m venv .venv && .venv/bin/pip install -r requirements-dev.txt     # Windows: .venv\Scripts\pip
.venv/bin/python -m pytest                     # the tests (Linux, Windows, macOS)
sudo .venv/bin/python -m pytest tests/test_linux_root.py    # Linux: the real fanotify path
.venv/bin/ruff check .
.venv/bin/pyinstaller --noconfirm --clean packaging/phagos.spec            # dist/phagos (or Phagos.app)
```

The installers are made by [`.github/workflows/release.yml`](.github/workflows/release.yml): on a
`v*` tag it builds every package, runs the tests and installs each on a runner of its system, checks
that the installed service quarantines the test file, removes it again, and attaches the files and
`SHA256SUMS` to a draft release. Run by hand with a tag and some systems ticked, it builds those from
the tag's commit and adds their files to that existing release, rewriting `SHA256SUMS` for all files.

```text
phagos/cli.py      the phagos command and entry point for all Phagos programs
phagos/core/       engines, scanner, quarantine, history; no operating-system calls
phagos/platform/   linux.py (fanotify, dpkg/rpm), windows.py (Authenticode, profiles), macos.py (codesign, rusage), watch.py
phagos/service.py  the service: real-time protection, behaviour, decoys, scans, the API
phagos/ipc.py      Unix socket / named pipe that names its caller
phagos/agent.py    per user: notifications and the Phagos Security window (local web page)
phagos/ui/         index.html, the page displayed in the Phagos Security window
phagos/winservice.py  hosts the service for the Windows Service Control Manager
phagos/linux_install.py  installs or removes the service from the Linux AppImage
phagos/testfile.py  the harmless test file recognised by Phagos
phagos/rules/      the signature rules and blocklist
tests/             automated tests for the engines, service and platform integration
packaging/         PyInstaller, Inno Setup, pkgbuild, .deb and AppImage scripts, the smoke test
```

## Contributing

Bug reports, false positives, signature rules, tests on more computers and pull requests are welcome:
see [CONTRIBUTING.md](CONTRIBUTING.md).

## Licence

MIT, see [LICENSE](LICENSE). Third-party components and their licences: [LICENSES.md](LICENSES.md).
Report security problems as described in [SECURITY.md](SECURITY.md).
