# Known issues and limits

## Everywhere

- **Its own signatures only.** Phagos has in-house rules and a blocklist, not a database of millions
  of known samples: it catches the families its rules and immune engines describe, and misses most
  specific known malware that a commercial or ClamAV database would name.
- **No measured detection rate, no certification.** Phagos has not been tested by AV-TEST,
  AV-Comparatives or any other lab.
- **Not against administrator- or kernel-level malware.** Phagos runs as a system service; malware
  with the same rights can stop it.
- **Behaviour monitoring samples every 2 s,** so a fast ransomware gets a few seconds of work before
  it is paused (in AIRUX's QEMU check, a simulator rewriting about 50 files a second was paused after
  136 of its 400 test files). Decoy files stop it as soon as it reaches one.
- **Under a flood of writes, some files are not scanned when written.** At most 4,000 written files
  wait for a scan; the rest are skipped (counted in the status). They are still checked when someone
  runs them.
- **Your own scripts can be paused** if they rewrite many files with random-looking data quickly
  (encrypting backups, for example). Choose "Allow" once; Phagos remembers the script.
- **Negative Selection alone never blocks.** An unusual program (a new build, a tool you compiled)
  is only noted in the history unless the heuristics or signatures agree.
- **The Phagos Security window is a local web page** (127.0.0.1, a random port and a secret token)
  opened in an app window of Edge, Chrome, Chromium or Brave when one is installed, else in your
  default browser.
- **Not code-signed.** See the install notes in the README.

## Windows

- **Programs are stopped right after they start, not blocked before.** The process list is checked
  twice a second; a program that runs for less than that can be missed (its file is still scanned
  when it is written).
- **Which program wrote a file is inferred,** from per-process write counters at each 2-second
  tick, not reported by Windows. With several programs writing heavily at once, the busiest one is
  charged.
- **Smart App Control** (on by default on some new Windows 11 PCs) can block unsigned programs with
  no way to allow them. Phagos cannot be installed on such a PC until it is code-signed. On the
  development PC, Smart App Control also blocked pywin32's `win32api` module, so Phagos does not use
  it (the service host and the elevation prompt use the Windows API directly).
- **The usual EICAR test file is removed by Windows Defender** before Phagos sees it; use Phagos's
  own test file (`phagos test-file`).
- **Notifications have no buttons** on Windows: when a decision is needed, the Phagos Security window
  opens at it.
- **x64 only.** Windows on ARM runs it through emulation (not tested).

## macOS

- **Programs are stopped right after they start, not blocked before** (no Endpoint Security
  entitlement; Apple grants it only to approved developers).
- **Full Disk Access must be granted by you.** Without it, Phagos cannot read your Desktop, Documents
  and Downloads, and the window says so. The automated release check runs without it, so it tests
  `/Users/Shared` instead.
- **Tested only on GitHub's macOS runners** (Apple silicon and Intel), not on a person's Mac.
- **Which program wrote a file is inferred** from per-process write counters (`proc_pid_rusage`).

## Linux

- **Real-time checks fail open.** A program waits at most 1 s for its verdict; if a scan takes
  longer, the program runs and is scanned right after. If the service stops, the kernel lets
  everything run.
- **Package programs are checked on their first 256 KiB and last 64 KiB when they start,** not hashed
  in full; the full scan's package check (`dpkg --verify`) finds replaced system programs on Debian
  and Ubuntu. On rpm systems a program is only checked against its package when a rule matches it.
- **Without fanotify permission events** (rare kernels), Phagos falls back to the folder watcher and
  stops programs right after they start, as on Windows and macOS.
- **The AppImage's service unpacks itself** to a temporary folder at every start (no FUSE needed).
- **Not for AIRUX:** AIRUX has Phagos built in; the `.deb` conflicts with it and the AppImage refuses
  to install its service there.
