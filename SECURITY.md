# Security

## Report a problem

Please do not open a public issue. Use **Security → Report a vulnerability** in this repository, or the form at https://mydigitalcertificates.com/help without technical details, and we will agree a private way to talk.

## The only official copies

- https://github.com/mydigitalcertificates/certroster
- https://mydigitalcertificates.com

CertRoster is one readable Python script. We do not publish it on PyPI, npm or Docker Hub, and we do not offer an .exe, an installer or a browser extension. Anything like that using this name is not ours. If a copy does not match the SHA-256 on the release page, do not run it, and tell us where you got it.

Versions up to 1.2 were called certscan. Other projects use that name too, and they have nothing to do with this one.

## How the files are protected

- Published releases are locked. Their files cannot be replaced, and their tags cannot be moved.
- Each release carries GitHub's signed record of the commit and the workflow that made it.
- `requirements.txt` lists each package with its fingerprint. pip refuses a package that does not match.
- The tests must pass before a release is made, and the build steps are pinned to exact commits.
- A job here compares the website's copy with the release every hour. The website makes its own comparison every day.

## What code scanners say about it

Security scanners flag two lines that allow old TLS versions. That is deliberate. CertRoster has to talk to old printers and consoles to report that they are out of date. It never sends passwords or data over those connections.
