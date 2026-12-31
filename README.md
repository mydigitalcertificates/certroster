# CertRoster

Find every TLS certificate on a network. CertRoster reports who issued each one, how long it lasts, when it expires, what key it uses, and whether it is ready for post-quantum cryptography.

It connects, reads the certificate and disconnects. It never logs in or changes anything. It sends nothing anywhere except the systems you scan and your own name server.

> **The only official copies are here and at [mydigitalcertificates.com](https://mydigitalcertificates.com).** There is no PyPI package, .exe or installer. [Check your copy](#check-that-your-copy-is-genuine) before you run it. Versions up to 1.2 were called certscan.

## Run it

Needs Python 3.10 or later. **New to Python? Follow the [step-by-step instructions](https://mydigitalcertificates.com/how-to-run-certroster)** for Windows, Mac and Linux.

Windows, in PowerShell:

```
mkdir "$HOME\certroster" -Force
cd "$HOME\certroster"
Invoke-WebRequest "https://github.com/mydigitalcertificates/certroster/releases/latest/download/certroster.py" -OutFile certroster.py -UseBasicParsing
Invoke-WebRequest "https://github.com/mydigitalcertificates/certroster/releases/latest/download/requirements.txt" -OutFile requirements.txt -UseBasicParsing
Get-FileHash certroster.py, requirements.txt
py -m venv env
.\env\Scripts\python -m pip install --only-binary :all: --require-hashes -r requirements.txt
.\env\Scripts\python certroster.py
```

Mac or Linux:

```
mkdir -p ~/certroster && cd ~/certroster
curl -fsSL -O https://github.com/mydigitalcertificates/certroster/releases/latest/download/certroster.py -O https://github.com/mydigitalcertificates/certroster/releases/latest/download/requirements.txt
shasum -a 256 certroster.py requirements.txt
python3 -m venv env
./env/bin/pip install --only-binary :all: --require-hashes -r requirements.txt
./env/bin/python certroster.py
```

The fingerprint line shows what you downloaded. Compare it with the [release page](../../releases/latest) before the last line.

With no address, it suggests your own network and asks you to confirm. Or name what to scan:

```
python certroster.py 192.168.1.0/24
python certroster.py 10.0.0.0/24 www.example.com mail.example.com:993
python certroster.py --file targets.txt --ports 443,8443,3389
python certroster.py --folder /etc/ssl
```

It writes `certificates.html`, `certificates.csv` and `certificates.json`, and opens the first one. Add `--no-open` to stop that. Load the JSON file at [mydigitalcertificates.com](https://mydigitalcertificates.com/#score) for a risk score, a list of fixes and an Excel workbook. The file is read in your browser and is not uploaded.

**Scan only networks you own or have written permission to test.** Tell your security team first, because a scan can set off alerts.

## What it checks

- Issuer: public CA, private CA or self-signed
- Certificates that came built into a device, such as a camera or printer, listed apart from the ones you manage
- Expiry, total lifetime and the longest a replacement can last under the 200, 100 and 47-day limits
- Key type and size, weak keys, and keys shared between systems
- CA certificates with P-256 keys, which browsers plan to stop trusting on March 15, 2027
- Public certificates still used for client login (mTLS)
- Hybrid post-quantum key exchange, and post-quantum keys in the certificate and every CA above it
- HTTPS, mail, directory, remote desktop and other common ports, including STARTTLS

## Check that your copy is genuine

Compare the SHA-256 of `certroster.py` and `requirements.txt` with the [release page](../../releases/latest).

- Windows: `Get-FileHash certroster.py, requirements.txt`
- Mac: `shasum -a 256 certroster.py requirements.txt`
- Linux: `sha256sum certroster.py requirements.txt`

For stronger proof, GitHub's own tool checks the signed record that the file was built here:

```
gh attestation verify certroster.py --repo mydigitalcertificates/certroster
```

[How the files are protected](SECURITY.md).

## If security software blocks it

EDR tools may stop this script or raise an alert. That is reasonable: a new Python script that connects to thousands of ports looks like an attacker mapping a network. Do not turn the protection off or work around it. Tell your security team first, and ask for an exception limited to one computer, this script and a set time. Do not ask for a general exception for Python. [More detail, and a note you can send them](https://mydigitalcertificates.com/how-to-run-certroster#blocked).

## Limits

It sees only what answers when you run it. It can miss systems behind a firewall, extra websites on one address unless you name them, and certificates held in cloud services. "Ready" describes algorithms. It is not a statement of compliance.

## Help

Open an issue for bugs. Do not post host names or scan files. For help with results, use the [help form](https://mydigitalcertificates.com/help).

## License

MIT. See [LICENSE](LICENSE).
