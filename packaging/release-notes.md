Phagos is an antivirus designed like an immune system: in-house signature rules plus three
artificial immune system engines (negative selection, clonal selection and the dendritic cell
algorithm from Danger Theory). It runs as a system service and pauses a program that starts
rewriting your files with random-looking (encrypted) data until you decide.

| File | For |
| --- | --- |
| `Phagos-<version>-windows-x64-setup.exe` | Windows 10 and 11, 64-bit |
| `Phagos-<version>-macos-arm64.pkg` | Macs with Apple silicon (M1 and later), macOS 11 or newer |
| `Phagos-<version>-macos-x86_64.pkg` | Macs with an Intel processor, macOS 11 or newer |
| `phagos-antivirus_<version>_amd64.deb` | Debian 12+, Ubuntu 22.04+, Linux Mint 21+ and other Debian-based systems |
| `Phagos-<version>-x86_64.AppImage` | other 64-bit Linux systems with glibc 2.36 or newer |
| `SHA256SUMS` | the SHA-256 of every file above |

**What it can and cannot do**

- Linux: a malicious program is blocked before it starts (fanotify). Windows and macOS: it is stopped
  right after it starts (about a second later), because without a kernel driver or Apple's
  Endpoint Security entitlement no program can hold another's start.
- Files are scanned when written. On macOS, give Phagos Full Disk Access (System Settings > Privacy &
  Security) or it cannot read your Desktop, Documents and Downloads.
- It does not protect against malware that already runs as an administrator or in the kernel.
- Its signatures are in-house rules, not a database of millions of known samples. No detection rate
  has been measured, and it is not certified by any testing lab.

**These files are not code-signed.** Windows SmartScreen and macOS Gatekeeper will warn you: check
the SHA-256 against `SHA256SUMS`, then choose "More info > Run anyway" (Windows) or open
System Settings > Privacy & Security and click "Open Anyway" (macOS). On Windows PCs where Smart App
Control is on, an unsigned program may be blocked with no way to allow it.

Every package in this release was installed on a GitHub Actions runner of its system, quarantined
the harmless Phagos test file, and was removed again before the release was made.
