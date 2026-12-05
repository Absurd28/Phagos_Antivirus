# Contributing to Phagos

Thanks for helping. Phagos is a free, open-source antivirus for Windows, macOS and Linux, designed like
an immune system, and every bug report, test on another PC and pull request makes it better.

Ways to help:

- **Try it on your computer** ([download](https://bytedock.pages.dev/software/phagos/)) and tell us
  what worked and what didn't: installing, the test file, scans, false alarms, things it slowed down.
- **Report a false positive or a missed threat**, a bug, or an idea with the
  [issue forms](https://github.com/Absurd28/Phagos_Antivirus/issues/new/choose).
- **Write signature rules**: the format is described in
  [`phagos/core/engines/rules.py`](phagos/core/engines/rules.py), and the rules are in
  [`phagos/rules/`](phagos/rules/).
- **Improve the docs**: anything that confused you is worth a fix.
- **Send a pull request**: look for issues labelled
  [`good first issue`](https://github.com/Absurd28/Phagos_Antivirus/labels/good%20first%20issue) or
  [`help wanted`](https://github.com/Absurd28/Phagos_Antivirus/labels/help%20wanted).

**Security problems in Phagos itself do not go in public issues.** See [SECURITY.md](SECURITY.md).
**Never attach live malware** to an issue or pull request: describe what Phagos missed, or give its
SHA-256 and where the sample is available to researchers.

## Build and run the tests

You need Python 3.11 or newer (CI uses 3.12) on Linux, Windows or macOS.

```sh
git clone https://github.com/Absurd28/Phagos_Antivirus.git && cd Phagos_Antivirus
python -m venv .venv && .venv/bin/pip install -r requirements-dev.txt     # Windows: .venv\Scripts\pip
.venv/bin/python -m pytest                     # the tests (Linux, Windows, macOS)
sudo .venv/bin/python -m pytest tests/test_linux_root.py    # Linux: the real fanotify path
.venv/bin/ruff check .
```

On Windows, use `.venv\Scripts\python` and `.venv\Scripts\ruff` in place of `.venv/bin/...`.

CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs on every push and pull request:
`ruff check .` and `python -m compileall -q phagos packaging tests`, then `python -m pytest -q -rs` on
Linux, Windows and macOS, and on Linux also the fanotify test as root.

To build the program itself:

```sh
.venv/bin/pyinstaller --noconfirm --clean packaging/phagos.spec            # dist/phagos (or Phagos.app)
```

The installers (Windows setup, macOS `.pkg`, `.deb`, AppImage) are built and tested on GitHub's
runners by [`.github/workflows/release.yml`](.github/workflows/release.yml); you don't need to build
them for a pull request. See [Build and test](README.md#build-and-test) in the README.

## Report a bug well

Use the [bug report form](https://github.com/Absurd28/Phagos_Antivirus/issues/new?template=bug_report.yml)
(or the false positive form for a harmless file Phagos flagged). A good report lets someone else see
the bug on their own computer:

1. **Search first**: the bug may already be reported, or listed in [KNOWN_ISSUES.md](KNOWN_ISSUES.md).
2. **Steps**: what you did, one step per line.
3. **Expected and actual**: what you thought would happen, and what did (the exact message, or a
   screenshot).
4. **Version and system**: `phagos --version`, the operating system and its version, and how you
   installed Phagos (Windows setup, `.pkg`, `.deb`, AppImage, built into AIRUX, from source).
5. **Logs**: the service writes `phagos.log` in its state folder: `/var/lib/phagos` (Linux),
   `C:\ProgramData\Phagos` (Windows), `/Library/Application Support/Phagos` (macOS). On Linux,
   `journalctl -u phagos` also has it. `phagos history` lists what Phagos detected and did.
   **Read logs before you paste them**: they contain file paths and program names. Remove anything
   private.

One bug per issue, please.

## Send a pull request

1. For anything bigger than a small fix, open an issue first so we can agree on the approach.
2. Fork the repository and create a branch from `main`.
3. Keep the change focused: one fix or feature per pull request.
4. Add or update tests in `tests/` for what you changed. A new signature rule needs a test that it
   matches what it should and does **not** match ordinary files (false positives hurt users too).
5. Keep the platform split: `phagos/core/` makes no operating-system calls; those go in
   `phagos/platform/`.
6. Never weaken what [SECURITY.md](SECURITY.md) says the service trusts and checks: the caller's
   identity on the local API, administrator rights for restoring, allowing, deleting and turning
   protection off, and the window's local-only web server. A change that bypasses them will not be
   merged.
7. Run the tests and `ruff check .` (above).
8. Write commit messages like the existing history: a short summary of what changed
   (for example *"Service: open the API only after real-time protection runs"*), and more detail below
   it if needed.
9. Open the pull request: say what it changes and why, on which systems you tested it, and link the
   issue (`Fixes #123`). CI must pass on all three systems before it can be merged.
10. New dependencies or third-party files must have a licence compatible with MIT and go into
    [LICENSES.md](LICENSES.md).

Reviews may ask for changes; that is normal, not a rejection.

## Licence

Phagos is released under the [MIT License](LICENSE). By sending a contribution you agree that it is
released under the same licence, and that you have the right to submit it. You keep the copyright to
your work.

## Get featured on ByteDock

People whose contributions are accepted (code, rules, docs, bug reports that lead to a fix, or test
results on your system) can be featured on ByteDock, the app store where Phagos is listed. See
[bytedock.pages.dev/contribute](https://bytedock.pages.dev/contribute/).
