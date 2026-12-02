# Licences

Phagos itself is MIT-licensed (see [LICENSE](LICENSE)). The downloads bundle these components:

| Component | Version | Licence | Used for |
| --- | --- | --- | --- |
| CPython | 3.12 (Linux build: the `python:3.12-bookworm` image) | Python Software Foundation License | the runtime |
| psutil | 7.2.2 | BSD-3-Clause | processes: list, suspend, resume, write counters |
| watchdog | 7.1.1 | Apache-2.0 | folder change notifications (Windows, macOS, Linux fallback) |
| pywin32 | 312 (Windows only) | PSF-2.0 | the named pipe, security tokens and file owners |
| PyInstaller bootloader | 6.22.3 | GPL-2.0 with a bootloader exception that allows bundling any program | the frozen program |

Tools used only to build the packages (not shipped): PyInstaller, Inno Setup 6.7.1 (Windows
installer; its own licence permits using it for any software), Apple's pkgbuild and productbuild,
dpkg-deb, appimagetool 1.9.1 (MIT; the AppImage runtime it embeds is MIT too).

The rules in `phagos/rules/` are written for Phagos and are MIT-licensed with it. The EICAR test
string appears only as hex bytes, used to recognise the standard test file.
