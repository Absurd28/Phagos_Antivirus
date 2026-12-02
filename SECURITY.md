# Security

Phagos runs with administrator rights, so a flaw in it matters. If you find one (a way for an
ordinary user to make the service act on files that are not theirs, to bypass the administrator
check, or to crash it), please report it privately through GitHub's
[security advisories](https://github.com/Absurd28/Phagos_Antivirus/security/advisories/new) rather
than in a public issue. Include the system, the Phagos version (`phagos --version`) and the steps.

Malware samples: do not attach live malware to issues. Describe what Phagos missed, or share a
SHA-256 and where the sample is available to researchers.

What the service trusts and checks:

- The API is a local socket (Linux, macOS) or named pipe (Windows); every request is judged by the
  caller's identity from the operating system (uid, or Windows account and elevation). Restoring,
  allowing, deleting quarantined files and turning protection off need an administrator.
- The window's local web server listens on 127.0.0.1 only, with a random port and a secret token in
  a file only its user can read, checks the Host header, and refuses cross-origin requests.
- Quarantined files are compressed and masked so they cannot run, and stored where only the service
  and administrators can read them.
