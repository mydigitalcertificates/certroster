# certscan

Find every TLS certificate on a network. certscan reports who issued each one, how long it lasts, when it expires, what key it uses, and whether it is ready for post-quantum cryptography.

It connects, reads the certificate and disconnects. It never logs in, changes nothing and sends nothing anywhere except the systems you scan and your own name server.

## Run it

Needs Python 3.10 or later. **New to Python? Follow the [step-by-step instructions](https://mydigitalcertificates.com/how-to-run-certscan)** for Windows, Mac and Linux.

Windows, in PowerShell:

```
mkdir "$HOME\certscan" -Force
cd "$HOME\certscan"
Invoke-WebRequest "https://github.com/mydigitalcertificates/certscan/releases/latest/download/certscan.py" -OutFile certscan.py -UseBasicParsing
py -m venv env
.\env\Scripts\python -m pip install cryptography certifi
.\env\Scripts\python certscan.py
```

Mac or Linux:

```
mkdir -p ~/certscan && cd ~/certscan
curl -fsSLO https://github.com/mydigitalcertificates/certscan/releases/latest/download/certscan.py
python3 -m venv env
./env/bin/pip install cryptography certifi
./env/bin/python certscan.py
```

With no address, it suggests the 254 addresses around your computer and asks you to confirm. Or name what to scan:

```
python certscan.py 192.168.1.0/24
python certscan.py 10.0.0.0/24 www.example.com mail.example.com:993
python certscan.py --file targets.txt --ports 443,8443,3389
python certscan.py --folder /etc/ssl
```

It writes `certificates.html`, `certificates.csv` and `certificates.json`. Load the JSON file at [mydigitalcertificates.com](https://mydigitalcertificates.com/#score) for a risk score, a list of fixes and an Excel workbook. The file is read in your browser and is not uploaded.

**Scan only networks you own or have written permission to test.** Tell your security team first, because a scan can set off alerts.

## What it checks

- Issuer: public CA, private CA or self-signed
- Expiry, total lifetime and the longest a replacement can last under the 200, 100 and 47-day limits
- Key type and size, weak keys, and keys shared between systems
- CA certificates with P-256 keys, which browsers plan to stop trusting on March 15, 2027
- Public certificates still used for client login (mTLS)
- Hybrid post-quantum key exchange, and post-quantum keys in the certificate and every CA above it
- HTTPS, mail, directory, remote desktop and other common ports, including STARTTLS

## Check that your copy is genuine

Compare the SHA-256 of your copy with the one on the [release page](../../releases). Version 1.2:

```
9e56f3bf3acb64962dfea9df20dc59c0d38e055ad48d4cd42d7efb0024cdcc43
```

Windows: `Get-FileHash certscan.py -Algorithm SHA256`. Mac: `shasum -a 256 certscan.py`. Linux: `sha256sum certscan.py`.

A daily job here compares the copy on mydigitalcertificates.com with the release.

## If security software blocks it

EDR tools may stop this script or raise an alert. That is reasonable: a new Python script that connects to thousands of ports looks like an attacker mapping a network. Do not turn the protection off or work around it. Tell your security team first, and ask for an exception limited to one computer, this script and a set time. Do not ask for a general exception for Python. [More detail, and a note you can send them](https://mydigitalcertificates.com/how-to-run-certscan#blocked).

## Limits

It sees only what answers when you run it. It can miss systems behind a firewall, extra websites on one address unless you name them, and certificates held in cloud services. "Ready" describes algorithms. It is not a statement of compliance.

## Help

Open an issue for bugs. Do not post host names or scan files. For help with results, use the [help form](https://mydigitalcertificates.com/help).

## License

MIT. See [LICENSE](LICENSE).
