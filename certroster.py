"""
CertRoster - find every TLS certificate on a network and report who issued it,
how long it lasts, when it expires, what algorithm it uses, and whether it is
ready for post-quantum cryptography.

    pip install -r requirements.txt
    python certroster.py 192.168.1.0/24
    python certroster.py 10.0.0.0/24 www.example.com mail.example.com:993
    python certroster.py --file targets.txt --ports 443,8443,3389
    python certroster.py --folder /etc/ssl          (certificate files on this computer)

It writes certificates.html, certificates.csv and certificates.json. Load the
.json file at mydigitalcertificates.com for a risk score and an Excel workbook.
The file is read inside your browser and is not uploaded.

Only scan networks you own or have written permission to test. The program
connects, reads the certificate and disconnects. It never logs in.
"""
import argparse
import concurrent.futures as cf
import csv
import datetime as dt
import hashlib
import html
import ipaddress
import json
import os
import re
import socket
import ssl
import struct
import sys
import warnings
import webbrowser
from pathlib import Path

try:
    import certifi
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, pkcs7
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, ExtensionOID, NameOID
except ImportError:
    sys.exit("Two packages are missing from this copy of Python. Run:\n"
             f'    "{sys.executable}" -m pip install cryptography certifi\n'
             "Did you set up the env folder? Then start it with that copy of Python instead. See\n"
             "    https://mydigitalcertificates.com/how-to-run-certroster")

warnings.filterwarnings("ignore")  # old devices trigger many library warnings

VERSION = "1.3"
REPORT_SITE = "https://mydigitalcertificates.com"
CERT_FILES = (".pem", ".crt", ".cer", ".der", ".p7b", ".p7c")
UTC = dt.timezone.utc
DEFAULT_PORTS = "443,8443,4443,9443,10443,636,993,995,465,587,25,3389,5986,8006,5001"
MAX_ADDRESSES = 65536

# Certificates these makers build into their products. Owners usually cannot change them,
# so they are reported apart from certificates someone here manages. The website uses the same list.
DEVICE_MAKERS = (
    r"ubiquiti|ubnt|unifi|hewlett.?packard|\bhpe?\b|control4|\btesla\b|enphase|\benvoy-\d|sony|google (inc|llc)|\bcast\b|"
    r"\bdell\b|idrac|supermicro|lenovo|canon|epson|brother|xerox|ricoh|lexmark|kyocera|konica|synology|qnap|"
    r"philips|signify|samsung|\blg\b|\broku\b|sonos|axis communications|hikvision|dahua|\bapc\b|schneider electric|\beaton\b|"
    r"netgear|tp-?link|mikrotik|linksys|d-link|\basus")

# Maximum lifetime of a publicly trusted TLS certificate, by issue date
# (CA/Browser Forum ballot SC-081v3).
LIFETIME_RULES = [
    (dt.datetime(2029, 3, 15, tzinfo=UTC), 47),
    (dt.datetime(2027, 3, 15, tzinfo=UTC), 100),
    (dt.datetime(2026, 3, 15, tzinfo=UTC), 200),
    (dt.datetime(2020, 9, 1, tzinfo=UTC), 398),
]

# Post-quantum signature algorithms, by object identifier (NIST FIPS 204 / 205).
PQ_OIDS = {
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}
for _i, _n in enumerate(
    "SHA2-128s SHA2-128f SHA2-192s SHA2-192f SHA2-256s SHA2-256f "
    "SHAKE-128s SHAKE-128f SHAKE-192s SHAKE-192f SHAKE-256s SHAKE-256f".split()
):
    PQ_OIDS[f"2.16.840.1.101.3.4.3.{20 + _i}"] = f"SLH-DSA-{_n}"

# Hybrid key exchange groups: these protect the traffic, not the certificate.
PQ_GROUPS = {0x11EC: "X25519MLKEM768", 0x11EB: "SecP256r1MLKEM768", 0x11ED: "SecP384r1MLKEM1024"}


# --------------------------------------------------------------- networking

def recv_exact(sock, n):
    data = b""
    while len(data) < n:
        part = sock.recv(n - len(data))
        if not part:
            raise ConnectionError("connection closed")
        data += part
    return data


def read_reply(sock):
    """Read one SMTP / POP3 / IMAP reply (multi-line SMTP replies included)."""
    data = b""
    while len(data) < 16384:
        part = sock.recv(2048)
        if not part:
            break
        data += part
        if data.endswith(b"\n"):
            last = data.rstrip(b"\r\n").split(b"\n")[-1]
            if not re.match(rb"^\d{3}-", last):
                break
    return data


def starttls(sock, port):
    """Ask plain-text services to switch to TLS before the handshake."""
    if port in (25, 587):
        read_reply(sock)
        sock.sendall(b"EHLO certroster.local\r\n")
        if b"STARTTLS" not in read_reply(sock).upper():
            raise ConnectionError("no STARTTLS offered")
        sock.sendall(b"STARTTLS\r\n")
        if not read_reply(sock).startswith(b"220"):
            raise ConnectionError("STARTTLS refused")
    elif port == 143:
        read_reply(sock)
        sock.sendall(b"a1 STARTTLS\r\n")
        if b"A1 OK" not in read_reply(sock).upper():
            raise ConnectionError("STARTTLS refused")
    elif port == 110:
        read_reply(sock)
        sock.sendall(b"STLS\r\n")
        if not read_reply(sock).startswith(b"+OK"):
            raise ConnectionError("STLS refused")
    elif port == 3389:  # Windows Remote Desktop
        sock.sendall(bytes.fromhex("030000130ee000000000000100080003000000"))
        head = recv_exact(sock, 4)
        body = recv_exact(sock, struct.unpack(">H", head[2:4])[0] - 4)
        if len(body) < 15 or body[7] != 2:
            raise ConnectionError("Remote Desktop did not offer TLS")


def open_socket(host, port, timeout):
    sock = socket.create_connection((host, port), timeout=timeout)
    try:
        sock.settimeout(max(timeout, 5))
        starttls(sock, port)
    except BaseException:
        sock.close()
        raise
    return sock


def is_ip(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def fetch_chain(host, port, timeout):
    """Return (list of DER certificates, TLS version, cipher)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # Deliberate: we are listing certificates, including bad ones, not trusting them.
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.set_ciphers("ALL:@SECLEVEL=0")  # so old printers and iLOs still answer
    except (ssl.SSLError, ValueError):
        pass
    if hasattr(ssl, "OP_LEGACY_SERVER_CONNECT"):
        ctx.options |= ssl.OP_LEGACY_SERVER_CONNECT
    with open_socket(host, port, timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=None if is_ip(host) else host) as tls:
            leaf = tls.getpeercert(binary_form=True)
            chain = []
            try:
                if hasattr(tls, "get_unverified_chain"):  # Python 3.13+
                    chain = list(tls.get_unverified_chain())
                else:  # Python 3.10 - 3.12
                    chain = [ssl.PEM_cert_to_DER_cert(c.public_bytes())
                             for c in tls._sslobj.get_unverified_chain()]
            except (AttributeError, TypeError, ValueError):
                pass
            if not leaf:
                raise ConnectionError("no certificate presented")
            return chain or [leaf], tls.version(), (tls.cipher() or ("",))[0]


def accepts_old_tls(host, port, timeout):
    """Return the old TLS version a server still accepts, 'No', or 'Not tested'."""
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.maximum_version = ssl.TLSVersion.TLSv1_1
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except (ssl.SSLError, ValueError):
        return "Not tested"  # this Python cannot speak old TLS
    try:
        with open_socket(host, port, timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=None if is_ip(host) else host) as tls:
                return tls.version() or "No"
    except ssl.SSLError as exc:
        local = any(w in str(exc).upper() for w in ("NO_PROTOCOLS_AVAILABLE", "NO_CIPHERS_AVAILABLE"))
        return "Not tested" if local else "No"
    except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
        return "No"
    except (OSError, UnicodeError):
        return "Not tested"


def pq_client_hello(host):
    """A TLS 1.3 hello that offers only post-quantum hybrid key exchange.

    It carries no key share, so a server that supports one of the groups must
    answer with a HelloRetryRequest naming it. No post-quantum library needed.
    """
    def ext(kind, body):
        return struct.pack(">HH", kind, len(body)) + body

    groups = b"".join(struct.pack(">H", g) for g in PQ_GROUPS)
    sigs = b"".join(struct.pack(">H", s) for s in (
        0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807, 0x0808,
        0x0809, 0x080A, 0x080B, 0x0401, 0x0501, 0x0601, 0x0904, 0x0905, 0x0906))
    exts = b""
    if not is_ip(host):
        name = host.encode("idna")
        exts += ext(0, struct.pack(">HBH", len(name) + 3, 0, len(name)) + name)
    exts += ext(10, struct.pack(">H", len(groups)) + groups)
    exts += ext(13, struct.pack(">H", len(sigs)) + sigs)
    exts += ext(43, b"\x02\x03\x04")  # TLS 1.3 only
    exts += ext(45, b"\x01\x01")
    exts += ext(51, b"\x00\x00")      # empty key share list
    body = (b"\x03\x03" + os.urandom(32) + b"\x20" + os.urandom(32)
            + b"\x00\x06\x13\x01\x13\x02\x13\x03" + b"\x01\x00"
            + struct.pack(">H", len(exts)) + exts)
    hello = b"\x01" + struct.pack(">I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hello)) + hello


def parse_selected_group(message):
    """Pull the key_share group out of a ServerHello / HelloRetryRequest."""
    if len(message) < 39 or message[0] != 2:
        return None
    pos = 4 + 2 + 32
    pos += 1 + message[pos]  # session id
    pos += 3                 # cipher suite, compression
    end = pos + 2 + struct.unpack(">H", message[pos:pos + 2])[0]
    pos += 2
    while pos + 4 <= end:
        kind, size = struct.unpack(">HH", message[pos:pos + 4])
        if kind == 51 and size >= 2:
            return struct.unpack(">H", message[pos + 4:pos + 6])[0]
        pos += 4 + size
    return None


def probe_pq_key_exchange(host, port, timeout):
    """Return a group name, 'No', or 'Unknown'."""
    try:
        with open_socket(host, port, timeout) as sock:
            sock.sendall(pq_client_hello(host))
            head = recv_exact(sock, 5)
            body = recv_exact(sock, struct.unpack(">H", head[3:5])[0])
            if head[0] == 0x15:
                return "No"  # the server refused: none of the groups supported
            if head[0] == 0x16:
                return PQ_GROUPS.get(parse_selected_group(body), "No")
    except ConnectionRefusedError:
        return "Unknown"
    except ConnectionError:
        return "No"  # older servers simply hang up
    except (OSError, struct.error, IndexError, UnicodeError):
        pass
    return "Unknown"


# ----------------------------------------------------------------- analysis

def load_public_roots():
    roots = {}
    with open(certifi.where(), "rb") as fh:
        for cert in x509.load_pem_x509_certificates(fh.read()):
            roots.setdefault(cert.subject.public_bytes(), []).append(cert)
    return roots


def load_known_cas(folder_cas=()):
    """CA certificates this computer trusts, plus any found with --folder.

    Servers rarely send their root. On a company PC the operating system
    usually trusts the company's own root, which lets us find and check it.
    """
    known = {}
    ders = []
    try:
        ctx = ssl.create_default_context()
        ders = ctx.get_ca_certs(binary_form=True)
    except (ssl.SSLError, OSError):
        pass
    certs = list(folder_cas)
    for der in ders:
        try:
            certs.append(x509.load_der_x509_certificate(der))
        except ValueError:
            pass
    for cert in certs:
        try:
            known.setdefault(cert.subject.public_bytes(), []).append(cert)
        except ValueError:
            pass
    return known


def signed_by(cert, issuer):
    try:
        cert.verify_directly_issued_by(issuer)
        return True
    except Exception:
        return False


def attr(name, *oids):
    for oid in oids:
        found = name.get_attributes_for_oid(oid)
        if found:
            return str(found[0].value)
    return ""


def extension(cert, oid):
    try:
        return cert.extensions.get_extension_for_oid(oid).value
    except Exception:
        return None


def describe_key(cert):
    """Return (label, family, bits)."""
    oid = cert.public_key_algorithm_oid.dotted_string
    if oid in PQ_OIDS:
        return PQ_OIDS[oid], "PQ", 0
    try:
        key = cert.public_key()
    except Exception:
        return f"Unrecognised ({oid})", "?", 0
    if isinstance(key, rsa.RSAPublicKey):
        return f"RSA {key.key_size}", "RSA", key.key_size
    if isinstance(key, ec.EllipticCurvePublicKey):
        nice = {"secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}
        return f"ECDSA {nice.get(key.curve.name, key.curve.name)}", "EC", key.key_size
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519", "EC", 256
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448", "EC", 448
    if isinstance(key, dsa.DSAPublicKey):
        return f"DSA {key.key_size}", "DSA", key.key_size
    return type(key).__name__, "?", 0


def describe_signature(cert):
    oid = cert.signature_algorithm_oid.dotted_string
    if oid in PQ_OIDS:
        return PQ_OIDS[oid], True
    name = getattr(cert.signature_algorithm_oid, "_name", oid)
    return {"RSASSA-PSS": "RSA-PSS", "sha256WithRSAEncryption": "RSA with SHA-256",
            "sha384WithRSAEncryption": "RSA with SHA-384", "ecdsa-with-SHA256": "ECDSA with SHA-256",
            "ecdsa-with-SHA384": "ECDSA with SHA-384"}.get(name, name), False


def public_key_hash(cert):
    """Same value on two certificates means they share one private key."""
    digest = hashes.Hash(hashes.SHA256())
    try:
        digest.update(cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo))
    except Exception:
        return ""
    return digest.finalize().hex()


def is_p256(cert):
    return describe_key(cert)[0] == "ECDSA P-256"


def der_part(data, pos):
    """Return (start of contents, end) of the DER element at pos."""
    size, start = data[pos + 1], pos + 2
    if size & 0x80:
        count = size & 0x7F
        size, start = int.from_bytes(data[start:start + count], "big"), start + count
    if start + size > len(data):
        raise ValueError("certificate is cut short")
    return start, start + size


def der_wrap(tag, body):
    size = len(body)
    length = bytes([size]) if size < 128 else bytes([0x80 | (size.bit_length() + 7) // 8]) + size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([tag]) + length + body


def tidy(der):
    """Rewrite the two signature labels of a certificate that a strict reader refuses.

    Some devices add stray bytes there. Everything else is kept, so the names,
    dates and key are the real ones. The signature itself can no longer be checked.
    """
    def label(start, end):
        oid = der[start:der_part(der, start)[1]]
        return der_wrap(0x30, oid + (b"\x05\x00" if oid[2:].startswith(bytes.fromhex("2a864886f70d0101")) else b""))

    outer, _ = der_part(der, 0)
    tbs, tbs_end = der_part(der, outer)
    pos = tbs
    if der[pos] == 0xA0:                 # version
        pos = der_part(der, pos)[1]
    pos = der_part(der, pos)[1]          # serial number
    inside, inside_end = der_part(der, pos)
    after, after_end = der_part(der, tbs_end)
    body = der_wrap(0x30, der[tbs:pos] + label(inside, inside_end) + der[inside_end:tbs_end])
    return der_wrap(0x30, body + label(after, after_end) + der[after_end:])


def read_cert(der):
    """Return (certificate, True if it had to be tidied before it could be read)."""
    try:
        return x509.load_der_x509_certificate(der), False
    except ValueError as problem:
        try:
            return x509.load_der_x509_certificate(tidy(der)), True
        except (ValueError, IndexError):
            raise problem from None


def device_maker(cert, category, port):
    """Name the maker of a certificate that came built into a device, or ''."""
    if category == "Public CA":
        return ""
    names = [attr(n, oid) for n in (cert.issuer, cert.subject) for oid in (NameOID.ORGANIZATION_NAME, NameOID.COMMON_NAME)]
    if any(re.search(DEVICE_MAKERS, n, re.I) for n in names):
        return next(n for n in names if n)
    lifetime = (cert.not_valid_after_utc - cert.not_valid_before_utc).days
    # Windows makes its own Remote Desktop certificate every six months.
    return "Windows Remote Desktop" if category == "Self-signed" and port == 3389 and 180 <= lifetime <= 186 else ""


def classify(certs, roots, known=None):
    """Walk the chain. Returns (category, CA certificates used, chain note)."""
    leaf, sent, known = certs[0], certs[1:], known or {}
    if leaf.issuer == leaf.subject and signed_by(leaf, leaf):
        return "Self-signed", [], ""
    path, current = [], leaf
    for _ in range(10):
        anchors = [r for r in roots.get(current.issuer.public_bytes(), []) if signed_by(current, r)]
        if anchors:
            # If the CA has several roots under one name, prefer one that is not P-256.
            anchors.sort(key=is_p256)
            missing = path and path[0] not in sent
            return "Public CA", path + [anchors[0]], "server does not send its full chain" if missing else ""
        options = sent + known.get(current.issuer.public_bytes(), [])
        nxt = next((c for c in options if c not in path and c.subject == current.issuer
                    and signed_by(current, c)), None)
        if nxt is None:
            break
        path.append(nxt)
        if nxt.issuer == nxt.subject:
            break
        current = nxt
    if extension(leaf, ExtensionOID.PRECERT_SIGNED_CERTIFICATE_TIMESTAMPS):
        # Certificate Transparency stamps only appear on publicly issued certificates.
        return "Public CA", path, "server does not send its full chain"
    # A server need not send the root itself, only the CAs between it and the root.
    complete = path and (path[0] in sent or path[0].issuer == path[0].subject)
    return "Private CA", path, "" if complete else "issuer certificate not sent"


def ca_readiness(leaf, ca_path, category):
    """Are the CAs above this certificate post-quantum?

    Returns (verdict, reason, root certificate or None, root verdict). The
    verdict is about the algorithms in the CA certificates that were seen. It
    is not a judgement of the company that runs the CA.
    """
    def state(label, family):
        return "Yes" if family == "PQ" else "Unknown" if family == "?" else "No"

    if category == "Self-signed":
        return "No CA", "Self-signed, so there is no CA to check", None, "No CA"
    root = ca_path[-1] if ca_path and ca_path[-1].issuer == ca_path[-1].subject else None
    keys = [(attr(c.subject, NameOID.COMMON_NAME, NameOID.ORGANIZATION_NAME) or "(no name)", *describe_key(c)[:2]) for c in ca_path]
    root_verdict = state(*keys[-1][1:]) if root else "Not seen"
    classical = [f"{name} uses {label}" for name, label, family in keys if state(label, family) == "No"]
    if classical:
        return "No", "; ".join(classical), root, root_verdict
    # The signature on a certificate shows what kind of key its issuer holds,
    # even when the issuer's own certificate was never sent.
    last = ca_path[-1] if ca_path else leaf
    if root is None and not describe_signature(last)[1]:
        label = describe_signature(last)[0]
        known_classical = re.search(r"rsa|ecdsa|ed25519|ed448|dsa", label, re.I)
        if known_classical:
            return "No", f"Issuer not seen, but it signs with {label}", None, root_verdict
        return "Unknown", f"Signature type not recognised ({label})", None, root_verdict
    if any(state(label, family) == "Unknown" for _, label, family in keys):
        return "Unknown", "A CA uses a key type this program does not recognise", root, root_verdict
    if root is None:
        return "Unknown", "The CAs seen are post-quantum, but the root was not seen", None, root_verdict
    return "Yes", "Every CA key up to the root is post-quantum: " + ", ".join(label for _, label, _ in keys), root, root_verdict


def validation_type(cert):
    """How the CA checked the owner, from the CA/Browser Forum policy numbers."""
    names = {"2.23.140.1.1": "Extended (EV)", "2.23.140.1.2.1": "Domain (DV)",
             "2.23.140.1.2.2": "Organization (OV)", "2.23.140.1.2.3": "Individual (IV)"}
    for info in extension(cert, ExtensionOID.CERTIFICATE_POLICIES) or []:
        if info.policy_identifier.dotted_string in names:
            return names[info.policy_identifier.dotted_string]
    return ""


def revocation_methods(cert):
    found = []
    aia = extension(cert, ExtensionOID.AUTHORITY_INFORMATION_ACCESS)
    if aia and any(d.access_method.dotted_string == "1.3.6.1.5.5.7.48.1" for d in aia):
        found.append("OCSP")
    if extension(cert, ExtensionOID.CRL_DISTRIBUTION_POINTS):
        found.append("CRL")
    return ", ".join(found) or "None"


def key_uses(eku):
    names = {"1.3.6.1.5.5.7.3.1": "Server", "1.3.6.1.5.5.7.3.2": "Client login", "1.3.6.1.5.5.7.3.3": "Code signing",
             "1.3.6.1.5.5.7.3.4": "Email", "1.3.6.1.5.5.7.3.8": "Time stamping", "1.3.6.1.5.5.7.3.9": "OCSP signing",
             "1.3.6.1.4.1.311.20.2.2": "Smart card login", "2.5.29.37.0": "Any"}
    return [names.get(u.dotted_string, u.dotted_string) for u in eku or []]


def max_lifetime(when):
    for start, days in LIFETIME_RULES:
        if when >= start:
            return days
    return None


def host_matches(host, names):
    host = host.lower().rstrip(".")
    for name in names:
        name = name.lower().rstrip(".")
        if name == host:
            return True
        if name.startswith("*.") and "." in host and host.split(".", 1)[1] == name[2:]:
            return True
    return False


def analyse(host, port, ders, tls_version, cipher, pq_kex, roots, now=None, old_tls="Not tested", stored=False, known=None):
    now = now or dt.datetime.now(UTC)
    leaf, odd = read_cert(ders[0])
    certs = [leaf]
    for der in ders[1:]:
        try:
            certs.append(x509.load_der_x509_certificate(der))
        except ValueError:
            pass
    category, ca_path, note = classify(certs, roots, known)
    if odd and leaf.issuer == leaf.subject:
        category, note = "Self-signed", ""
    maker = "" if stored else device_maker(leaf, category, port)
    endless = leaf.not_valid_after_utc.year == 9999  # the standard's way to say "no expiry date"
    ca_pq, ca_pq_reason, root, root_pq = ca_readiness(leaf, ca_path, category)
    start, end = leaf.not_valid_before_utc, leaf.not_valid_after_utc
    lifetime = round((end - start).total_seconds() / 86400)
    days_left = int((end - now).total_seconds() // 86400)
    key_label, family, bits = describe_key(leaf)
    sig_label, sig_pq = describe_signature(leaf)
    san = extension(leaf, ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
    dns = san.get_values_for_type(x509.DNSName) if san else []
    ips = [str(i) for i in san.get_values_for_type(x509.IPAddress)] if san else []
    eku = extension(leaf, ExtensionOID.EXTENDED_KEY_USAGE)
    cn = attr(leaf.subject, NameOID.COMMON_NAME)
    public = category == "Public CA"

    issues = []  # (severity, code, text)
    if end < now:
        issues.append(("high", "expired", "Expired"))
    elif start > now:
        issues.append(("high", "not_yet", "Not valid yet"))
    elif days_left <= 30:
        issues.append(("high", "expiring", f"Expires in {days_left} days"))
    p256_ca = [c for c in ca_path if is_p256(c)]
    if public and p256_ca:
        issues.append(("high", "p256_ca", "Issued under a P-256 CA key: browsers plan to stop trusting it on 15 Mar 2027"))
    if family == "RSA" and bits < 2048 or family == "DSA":
        issues.append(("high", "weak_key", f"Weak key ({key_label})"))
    elif family == "EC" and bits < 384 and not maker:
        issues.append(("medium", "small_curve", f"{key_label} key: NIST ends approval for new use after 31 Dec 2027"))
    if re.search(r"sha1|md5|md2", sig_label, re.I):
        issues.append(("high", "old_signature", f"Outdated signature ({sig_label})"))
    if tls_version in ("SSLv3", "TLSv1", "TLSv1.1"):
        issues.append(("high", "old_tls_only", f"Best protocol offered is {tls_version}"))
    elif old_tls.startswith("TLSv1"):
        issues.append(("medium", "old_tls_ok", f"Still accepts {old_tls}"))
    if not stored and not is_ip(host) and not host_matches(host, dns or [cn]):
        issues.append(("medium", "name_mismatch", "Name does not match the certificate"))
    if maker:
        issues.append(("low", "device_made", "Built into the device by its maker"))
    elif category == "Self-signed":
        issues.append(("medium", "self_signed", "Self-signed: no CA vouches for it"))
    if public and eku and ExtendedKeyUsageOID.CLIENT_AUTH in eku:
        issues.append(("medium", "client_login", "Also used for client login: public CAs stop issuing this by 15 Mar 2027"))
    if not public and not maker and lifetime > 825:
        issues.append(("low", "long_life", "No expiry date" if endless else f"Very long lifetime ({lifetime} days)"))
    if odd:
        issues.append(("low", "nonstandard", "Certificate breaks the standard format, so its signature was not checked"))
    if note and not maker:
        issues.append(("low", "chain_incomplete", note[0].upper() + note[1:]))

    chain = [{"name": attr(c.subject, NameOID.COMMON_NAME, NameOID.ORGANIZATION_NAME) or "(none)", "key": describe_key(c)[0],
              "expires": c.not_valid_after_utc.date().isoformat()} for c in ca_path]
    # A public root's own expiry is the browser's concern, so only the CAs below it count.
    below_root = [c for c in ca_path if not (public and c.issuer == c.subject)]
    ca_end = min((c.not_valid_after_utc for c in below_root), default=None)
    if ca_end and ca_end < now + dt.timedelta(days=365):
        issues.append(("high" if ca_end < now + dt.timedelta(days=30) else "medium", "ca_expiring",
                       f"A CA certificate above it expires on {ca_end.date().isoformat()}"))

    cert_pq = family == "PQ" and sig_pq
    kex_pq = pq_kex in PQ_GROUPS.values()
    if cert_pq and kex_pq and ca_pq in ("Yes", "No CA"):
        pq_ready = "Ready"
    elif cert_pq and kex_pq:
        pq_ready = "All but the CA"
    elif cert_pq:
        pq_ready = "Certificate only"
    elif kex_pq:
        pq_ready = "Traffic only"
    elif pq_kex in ("Unknown", "Not tested"):
        pq_ready = "Unknown"
    else:
        pq_ready = "Not ready"

    renew_max = max_lifetime(max(end, now)) if public else None
    return {
        "host": host, "port": port, "address": "", "name": cn or (dns[0] if dns else "(none)"),
        "alt_names": dns + ips, "category": category,
        "issuer": attr(leaf.issuer, NameOID.ORGANIZATION_NAME, NameOID.COMMON_NAME) or "(none)",
        "issuing_ca": attr(leaf.issuer, NameOID.COMMON_NAME),
        "ca_keys": [describe_key(c)[0] for c in ca_path],
        "issued": start.date().isoformat(), "expires": end.date().isoformat(),
        "lifetime_days": lifetime, "days_left": days_left, "next_max_lifetime": renew_max,
        "key": key_label, "signature": sig_label, "tls": tls_version, "cipher": cipher,
        "pq_key_exchange": pq_kex, "pq_certificate": "Yes" if cert_pq else "No", "pq_ready": pq_ready,
        "serial": format(leaf.serial_number, "x"), "sha256": hashlib.sha256(ders[0]).hexdigest(),
        "source": "file" if stored else "network", "device_maker": maker, "organization": attr(leaf.subject, NameOID.ORGANIZATION_NAME),
        "uses": key_uses(eku), "validation": validation_type(leaf), "revocation": revocation_methods(leaf),
        "wildcard": "Yes" if any(n.startswith("*.") for n in dns + [cn]) else "No",
        "chain": chain, "ca_expires": ca_end.date().isoformat() if ca_end else "", "old_tls": old_tls,
        "root": attr(root.subject, NameOID.COMMON_NAME, NameOID.ORGANIZATION_NAME) if root else "",
        "root_key": describe_key(root)[0] if root else "", "root_pq": root_pq,
        "root_expires": root.not_valid_after_utc.date().isoformat() if root else "",
        "ca_pq": ca_pq, "ca_pq_reason": ca_pq_reason,
        "public_key_sha256": public_key_hash(leaf),
        "issues": [{"level": a, "code": b, "text": c} for a, b, c in issues],
    }


# ------------------------------------------------------------------ targets

def parse_ports(text):
    ports = set()
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        low, _, high = part.partition("-")
        low, high = int(low), int(high or low)
        if not 1 <= low <= high <= 65535:
            raise ValueError(part)
        ports.update(range(low, high + 1))
    return sorted(ports)


def expand(targets, ports):
    """Turn networks, addresses, names and name:port into (host, port) pairs."""
    jobs = {}
    for item in targets:
        item = re.sub(r"^https?://", "", item.strip()).rstrip("/") if "://" in item else item.strip()
        if not item or item.startswith("#"):
            continue
        try:
            net = ipaddress.ip_network(item, strict=False)
        except ValueError:
            if "/" in item:
                raise ValueError(f"Not a network, address or host name: {item}") from None
            host, _, port = item.rpartition(":")
            if host and port.isdigit():
                jobs[(host.strip("[]"), int(port))] = 1
            else:
                jobs.update({(item, p): 1 for p in ports})
            continue
        if net.num_addresses > MAX_ADDRESSES:
            raise ValueError(f"{item} is too large. Scan {MAX_ADDRESSES:,} addresses (a /16) or fewer at a time.")
        hosts = [net.network_address] if net.num_addresses == 1 else net.hosts()
        for ip in hosts:
            jobs.update({(str(ip), p): 1 for p in ports})
    return list(jobs)


def read_cert_file(path):
    """Return the certificates in one file. Private keys in it are ignored."""
    with open(path, "rb") as fh:
        data = fh.read(2_000_000)
    blocks = re.findall(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", data, re.S)
    if blocks:
        return [x509.load_pem_x509_certificate(b) for b in blocks]
    if b"-----BEGIN PKCS7-----" in data:
        return list(pkcs7.load_pem_pkcs7_certificates(data))
    if b"-----BEGIN" in data or data[:1] != b"\x30":
        return []
    if path.lower().endswith((".p7b", ".p7c")):
        return list(pkcs7.load_der_pkcs7_certificates(data))
    return [x509.load_der_x509_certificate(data)]


def find_cas(folder):
    """CA certificates stored in a folder, so private chains can be completed."""
    found = []
    for base, _, names in os.walk(folder):
        for name in names:
            if name.lower().endswith(CERT_FILES):
                try:
                    certs = read_cert_file(os.path.join(base, name))
                except Exception:
                    continue
                for cert in certs:
                    basic = extension(cert, ExtensionOID.BASIC_CONSTRAINTS)
                    if basic and basic.ca:
                        found.append(cert)
    return found


def scan_folder(folder, roots, known):
    rows, failures, seen = [], [], set()
    for base, _, names in os.walk(folder):
        for name in sorted(names):
            path = os.path.join(base, name)
            if not name.lower().endswith(CERT_FILES):
                continue
            try:
                certs = read_cert_file(path)
            except Exception as exc:
                failures.append({"host": path, "port": 0, "error": f"could not read: {exc}"[:160]})
                continue
            if len(certs) > 25:
                continue  # a trust list, not this organisation's certificates
            for cert in certs:
                basic = extension(cert, ExtensionOID.BASIC_CONSTRAINTS)
                mark = (path, cert.fingerprint(hashes.SHA256()))
                if (basic and basic.ca) or mark in seen:
                    continue
                seen.add(mark)
                ders = [c.public_bytes(Encoding.DER) for c in [cert] + [c for c in certs if c is not cert]]
                try:
                    rows.append(analyse(path, 0, ders, "", "", "Not tested", roots, stored=True, known=known))
                except Exception as exc:
                    failures.append({"host": path, "port": 0, "error": f"unreadable certificate: {exc}"[:160]})
    return rows, failures


def place(row):
    return row["host"] + (f":{row['port']}" if row["port"] else "")


def scan_one(job, timeout, roots, check_pq, known=None):
    host, port = job
    try:
        socket.create_connection((host, port), timeout=timeout).close()
    except (OSError, UnicodeError):
        return None  # nothing listening
    try:
        ders, version, cipher = fetch_chain(host, port, timeout)
    except Exception as exc:
        text = str(exc)[:160] or type(exc).__name__
        if ssl.OPENSSL_VERSION_INFO < (3, 5) and "handshake failure" in text.replace("_", " ").lower():
            text += " (may be a post-quantum certificate; reading those needs a newer Python with OpenSSL 3.5+)"
        return {"host": host, "port": port, "error": text}
    kex = probe_pq_key_exchange(host, port, timeout) if check_pq else "Unknown"
    try:
        old = accepts_old_tls(host, port, timeout) if version in ("TLSv1.2", "TLSv1.3") else version
        row = analyse(host, port, ders, version, cipher, kex, roots, old_tls=old, known=known)
    except Exception as exc:
        return {"host": host, "port": port, "error": f"unreadable certificate: {exc}"[:160]}
    if is_ip(host):
        try:
            row["address"], row["host"] = host, socket.gethostbyaddr(host)[0]
        except OSError:
            row["address"] = host
    return row


# ------------------------------------------------------------------ reports

def safe_cell(value):
    """Stop spreadsheet programs from running text that came from a certificate."""
    text = "; ".join(value) if isinstance(value, list) else str("" if value is None else value)
    return "'" + text if text[:1] in "=+-@\t\r" and not re.fullmatch(r"-?\d+", text) else text


CSV_COLUMNS = ["host", "address", "port", "source", "name", "organization", "category", "device_maker", "issuer", "issuing_ca", "validation",
               "issued", "expires", "days_left", "lifetime_days", "next_max_lifetime", "key", "signature", "chain", "ca_expires",
               "uses", "wildcard", "revocation", "tls", "old_tls", "pq_ready", "pq_certificate", "pq_key_exchange",
               "ca_pq", "ca_pq_reason", "root", "root_key", "root_expires", "root_pq", "issues",
               "alt_names", "serial", "sha256", "public_key_sha256"]


def csv_value(row, column):
    if column == "issues":
        return [i["text"] for i in row["issues"]]
    if column == "chain":
        return [f"{c['name']} ({c['key']}, expires {c['expires']})" for c in row["chain"]]
    return row[column]


def write_csv(path, rows):
    with open(path, "w", newline="", encoding="utf-8-sig") as fh:
        out = csv.writer(fh)
        out.writerow(CSV_COLUMNS)
        for r in rows:
            out.writerow([safe_cell(csv_value(r, c)) for c in CSV_COLUMNS])


def tally(rows, key):
    counts = {}
    for r in rows:
        counts[r[key]] = counts.get(r[key], 0) + 1
    return sorted(counts.items(), key=lambda kv: (-kv[1], str(kv[0])))


def write_html(path, rows, failures, title):
    e = lambda v: html.escape(str(v), quote=True)
    total = len(rows)

    def bars(heading, key):
        items = tally(rows, key)
        shown, rest = items[:8], sum(n for _, n in items[8:])
        if rest:
            shown.append(("All others", rest))
        lines = "".join(
            f'<div class=bar><span>{e(k)}</span><i><b style="width:{100 * n / total:.1f}%"></b></i><em>{n}</em></div>'
            for k, n in shown)
        return f"<section><h2>{heading}</h2>{lines}</section>"

    def row(r):
        level = next((x for x in ("high", "medium", "low") if any(i["level"] == x for i in r["issues"])), "ok")
        issues = "".join(f'<li class={i["level"]}>{e(i["text"])}</li>' for i in r["issues"]) or "<li>None</li>"
        extra = f'<small>{e(r["address"])}</small>' if r["address"] and r["address"] != r["host"] else ""
        nxt = f'<small>next one: {r["next_max_lifetime"]} max</small>' if r["next_max_lifetime"] else ""
        endless = r["expires"].startswith("9999")
        left = "" if endless else f'{r["days_left"]} days left' if r["days_left"] >= 0 else f'{-r["days_left"]} days ago'
        return (
            f'<tr data-level={level}><td><strong>{e(place(r))}</strong>{extra}</td>'
            f'<td>{e(r["name"])}</td><td>{e(r["issuer"])}<small>{e("Built into the device" if r["device_maker"] else r["category"])}</small></td>'
            f'<td data-v="{r["days_left"]}"><span class=nb>{"No expiry date" if endless else e(r["expires"])}</span><small>{left}</small></td>'
            f'<td data-v="{r["lifetime_days"]}">{"No limit" if endless else str(r["lifetime_days"]) + " days"}{nxt}</td>'
            f'<td>{e(r["key"])}<small>{e(r["signature"])}</small></td>'
            f'<td>{e(r["pq_ready"])}<small>key exchange: {e(r["pq_key_exchange"])}</small><small>CA: {e(r["ca_pq"])}</small></td>'
            f"<td><ul>{issues}</ul></td></tr>")

    high = sum(any(i["level"] == "high" for i in r["issues"]) for r in rows)
    soon = sum(0 <= r["days_left"] <= 30 for r in rows)
    pq_traffic = sum(r["pq_ready"] in ("Ready", "Traffic only") for r in rows)
    pq_cert = sum(r["pq_certificate"] == "Yes" for r in rows)
    facts = [(total, "certificates found"), (high, "need action"), (soon, "expire within 30 days"),
             (pq_traffic, "protect traffic with post-quantum key exchange"), (pq_cert, "are post-quantum certificates")]
    fail = ""
    if failures:
        fail = ("<details><summary>" + str(len(failures)) + " places gave no readable certificate</summary><ul>"
                + "".join(f'<li>{e(place(f))} - {e(f["error"])}</li>' for f in failures) + "</ul></details>")
    page = f"""<!DOCTYPE html><html lang=en><head><meta charset=utf-8><title>{e(title)}</title>
<meta name=viewport content="width=device-width"><style>
*{{box-sizing:border-box}}body{{margin:0;font:15px/1.5 "Segoe UI",system-ui,sans-serif;color:#0a2540;background:#fff}}
header{{background:#0a2540;color:#fff;padding:32px 4vw}}h1{{margin:0 0 4px;font-size:32px;font-weight:400}}
header p{{margin:0;color:#8fd3ff}}dl{{display:flex;flex-wrap:wrap;gap:16px 40px;margin:24px 0 0}}dl div{{max-width:190px}}
dt{{font-size:40px;line-height:1.1;font-weight:300}}dd{{margin:0;color:#cfe6f7}}main{{padding:24px 4vw}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:8px 40px}}h2{{font-size:18px;margin:16px 0 8px}}
.bar{{display:grid;grid-template-columns:120px 1fr 32px;gap:10px;align-items:center;margin:5px 0}}.bar span{{overflow-wrap:anywhere}}
.bar i{{background:#e4eef6;height:14px}}.bar b{{display:block;height:14px;background:#1f7fb8}}.bar em{{font-style:normal;text-align:right}}
.tools{{display:flex;flex-wrap:wrap;gap:12px;margin:28px 0 12px}}input,select{{font:inherit;padding:10px;border:1px solid #6b8299;min-width:240px}}
.scroll{{overflow-x:auto}}table{{border-collapse:collapse;width:100%;min-width:1080px}}th,td{{text-align:left;vertical-align:top;padding:10px;border-bottom:1px solid #d5e0ea}}
th button{{font:inherit;font-weight:600;background:none;border:0;padding:0;cursor:pointer;color:inherit}}td{{overflow-wrap:anywhere}}
.nb{{white-space:nowrap}}small{{display:block;color:#4c6379}}ul{{margin:0;padding-left:16px}}li.high{{color:#b3123f;font-weight:600}}
@media print{{.tools{{display:none}}}}</style></head><body>
<header><h1>Certificate inventory</h1><p>{e(title)}</p><dl>{"".join(f"<div><dt>{n}</dt><dd>{t}</dd></div>" for n, t in facts)}</dl></header>
<main><div class=grid>{bars("Who issued them", "issuer")}{bars("Type of issuer", "category")}{bars("Key algorithm", "key")}{bars("Post-quantum readiness", "pq_ready")}{bars("Is the CA post-quantum?", "ca_pq")}</div>
<div class=tools><input id=q type=search aria-label="Search" placeholder="Search host, issuer, algorithm"><select id=f aria-label="Filter">
<option value="">All certificates</option><option value=high>Need action</option><option value=medium>Worth reviewing</option></select></div>
<div class=scroll><table><thead><tr>{"".join(f"<th><button>{h}</button></th>" for h in ("Where", "Certificate name", "Issued by", "Expires", "Lifetime", "Algorithm", "Post-quantum", "Issues"))}</tr></thead>
<tbody>{"".join(row(r) for r in rows)}</tbody></table></div>{fail}
<h2>Get a risk score</h2><p>Load the .json file from this scan at <a href="{REPORT_SITE}/#score">mydigitalcertificates.com</a> for a risk score, an action plan
and an Excel workbook. The file is read inside your browser and is not uploaded.</p>
<h2>How to read the post-quantum column</h2><p>"Traffic only" means the connection is protected against someone recording it now and
decrypting it later, but the certificate still uses classical signatures. That is the best a public website can do until the public
post-quantum certificates planned for 2027 arrive. "Ready" means the traffic, the certificate and every CA above it are post-quantum,
which today is only practical inside a private PKI. "CA" reports the algorithms in the CA certificates that were seen. It does not rate the company behind them.</p></main>
<script>{{const b=document.querySelector('tbody'),q=document.getElementById('q'),f=document.getElementById('f');
const go=()=>{{for(const r of b.rows)r.hidden=!(r.textContent.toLowerCase().includes(q.value.toLowerCase())&&(!f.value||r.dataset.level===f.value))}};
q.oninput=f.onchange=go;document.querySelectorAll('th button').forEach((h,i)=>{{let d=1;h.onclick=()=>{{
const v=r=>r.cells[i].dataset.v??r.cells[i].textContent;[...b.rows].sort((x,y)=>d*(isNaN(v(x))||isNaN(v(y))?v(x).localeCompare(v(y)):v(x)-v(y))).forEach(r=>b.append(r));d=-d}}}})}}</script></body></html>"""
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(page)


# --------------------------------------------------------------------- main

def my_netmask(address):
    """Ask the operating system for the size of the network this address is on. Runs no other program."""
    want = socket.inet_aton(address)
    if os.name == "nt":
        import ctypes
        table, size = ctypes.create_string_buffer(65536), ctypes.c_ulong(65536)
        if ctypes.windll.iphlpapi.GetIpAddrTable(table, ctypes.byref(size), 0):
            return None
        for i in range(struct.unpack_from("<I", table.raw)[0]):
            ip, _, mask = struct.unpack_from("<4sI4s", table.raw, 4 + 24 * i)
            if ip == want:
                return socket.inet_ntoa(mask)
        return None
    import fcntl
    get_address, get_mask = (0xC0206921, 0xC0206925) if sys.platform == "darwin" else (0x8915, 0x891B)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for _, name in socket.if_nameindex():
            ask = struct.pack("16s16x", name.encode()[:15])
            try:
                if fcntl.ioctl(s, get_address, ask)[20:24] == want:
                    return socket.inet_ntoa(fcntl.ioctl(s, get_mask, ask)[20:24])
            except OSError:
                pass
    return None


def my_network():
    """Return (network to suggest, note about a larger network or '')."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))  # sends nothing; just picks the local address
            address = s.getsockname()[0]
    except OSError:
        return "192.168.1.0/24", ""
    around = str(ipaddress.ip_network(address + "/24", strict=False))
    try:
        net = ipaddress.ip_network(f"{address}/{my_netmask(address)}", strict=False)
    except (ValueError, OSError, AttributeError, struct.error):
        return around, ""
    if net.prefixlen > 30:
        return around, ""
    if net.prefixlen < 22:
        return around, f"Your network is larger than this ({net}). Type a bigger range if you want more of it."
    return str(net), ""


def open_report(path):
    """Show the report, but only where there is a screen to show it on."""
    if os.name != "nt" and sys.platform != "darwin" and not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return
    try:
        webbrowser.open(Path(path).resolve().as_uri())
    except (webbrowser.Error, OSError, ValueError):
        pass


def main(argv=None):
    ap = argparse.ArgumentParser(description="Find and categorise the TLS certificates on a network.",
                                 epilog="Only scan networks you own or have written permission to test.")
    ap.add_argument("targets", nargs="*", help="network (10.0.0.0/24), address, host name, or name:port")
    ap.add_argument("--file", help="text file with one target per line")
    ap.add_argument("--folder", help="also read certificate files in this folder and the folders below it")
    ap.add_argument("--ports", default=DEFAULT_PORTS, help="ports to check (default: %(default)s)")
    ap.add_argument("--timeout", type=float, default=2.0, help="seconds to wait for each connection")
    ap.add_argument("--workers", type=int, default=100, help="connections at once (lower is gentler)")
    ap.add_argument("--no-pq-check", action="store_true", help="skip the post-quantum key exchange test")
    ap.add_argument("--out", default="certificates", help="name for the report files")
    ap.add_argument("--no-open", action="store_true", help="do not open the report when the scan ends")
    ap.add_argument("--version", action="version", version=VERSION)
    args = ap.parse_args(argv)

    targets = list(args.targets)
    try:
        if args.file:
            with open(args.file, encoding="utf-8-sig") as fh:
                targets += fh.read().splitlines()
        if args.folder and not os.path.isdir(args.folder):
            raise ValueError(f"Not a folder: {args.folder}")
        if not targets and not args.folder:
            guess, more = my_network()
            print("Only scan networks you own or have permission to test. Press Enter to accept the suggestion.")
            if more:
                print(more)
            targets = [input(f"Network to scan [{guess}]: ").strip() or guess]
        jobs = expand(targets, parse_ports(args.ports))
    except (ValueError, OSError) as exc:
        ap.error(str(exc))
    if not jobs and not args.folder:
        ap.error("nothing to scan")

    roots = load_public_roots()
    known = load_known_cas(find_cas(args.folder) if args.folder else ())
    rows, failures, done = [], [], 0
    if args.folder:
        rows, failures = scan_folder(args.folder, roots, known)
        print(f"Read {len(rows)} certificates from files in {args.folder}")
    if jobs:
        print(f"Checking {len(jobs):,} address and port combinations...")
    with cf.ThreadPoolExecutor(max(1, args.workers)) as pool:
        futures = [pool.submit(scan_one, j, args.timeout, roots, not args.no_pq_check, known) for j in jobs]
        try:
            for fut in cf.as_completed(futures):
                done += 1
                res = fut.result()
                if res:
                    (failures if "error" in res else rows).append(res)
                if done % 200 == 0 or done == len(jobs):
                    print(f"\r  {done:,}/{len(jobs):,} checked, {len(rows)} certificates", end="", flush=True)
        except KeyboardInterrupt:
            pool.shutdown(wait=False, cancel_futures=True)
            print("\nStopped early. Saving what was found.")
    print()
    rows.sort(key=lambda r: (r["days_left"], r["host"], r["port"]))
    failures.sort(key=lambda r: (r["host"], r["port"]))
    if not rows:
        print(f"No certificates found. {len(failures)} places answered without a readable certificate.")
        for f in failures[:20]:
            print(f"  {place(f)}  {f['error']}")
        return 1

    stamp = dt.datetime.now().strftime("%d %b %Y %H:%M")
    write_csv(args.out + ".csv", rows)
    with open(args.out + ".json", "w", encoding="utf-8") as fh:
        json.dump({"tool": "CertRoster", "version": VERSION, "format": 2, "scanned": stamp,
                   "scanned_utc": dt.datetime.now(UTC).isoformat(timespec="seconds"), "certificates": rows, "no_certificate": failures}, fh, indent=2)
    write_html(args.out + ".html", rows, failures, f"Scanned {stamp}: " + ", ".join((targets + ([args.folder] if args.folder else []))[:4])
               + (" and more" if len(targets) > 4 else ""))

    clean = lambda s: re.sub(r"[^\x20-\x7e\u00a0-\uffff]", "?", str(s))
    print(f"\n{'WHERE':<32}{'ISSUER':<26}{'EXPIRES':<12}{'LEFT':>6}  {'KEY':<13}{'POST-QUANTUM':<16}CA IS PQ")
    for r in rows[:60]:
        print(clean(f"{place(r)[:31]:<32}{r['issuer'][:25]:<26}{'No expiry' if r['expires'].startswith('9999') else r['expires']:<12}"
                    f"{'-' if r['expires'].startswith('9999') else r['days_left']:>6}  {r['key'][:12]:<13}{r['pq_ready']:<16}{r['ca_pq']}"))
    if len(rows) > 60:
        print(f"... and {len(rows) - 60} more in the report")
    print(f"\n{len(rows)} certificates. Open {args.out}.html to see the report ({args.out}.csv opens in Excel).")
    print(f"For a risk score and action plan, load {args.out}.json at {REPORT_SITE} (it is not uploaded).")
    if sys.stdin.isatty() and sys.stdout.isatty() and not args.no_open:
        open_report(args.out + ".html")
    return 0


if __name__ == "__main__":
    sys.exit(main())
