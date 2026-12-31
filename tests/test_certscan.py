"""Starts real TLS servers on this computer and checks what certscan reports about them.  python tests/test_certscan.py"""
import csv, datetime as dt, ipaddress, json, os, socket, ssl, subprocess, sys, tempfile, threading, unittest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

SCRIPT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "certscan.py")
NOW = dt.datetime.now(dt.timezone.utc)


def make(folder, name, key, start=-1, days=90, issuer=None, signer=None, ca=False):
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer or subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(NOW + dt.timedelta(days=start)).not_valid_after(NOW + dt.timedelta(days=start + days))
            .add_extension(x509.BasicConstraints(ca, None), True)
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False).sign(signer or key, hashes.SHA256()))
    path = os.path.join(folder, name)
    with open(path + ".pem", "wb") as f: f.write(cert.public_bytes(ser.Encoding.PEM))
    with open(path + ".key", "wb") as f: f.write(key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
    return cert, path


def serve(path):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(path + ".pem", path + ".key")
    sock = socket.create_server(("127.0.0.1", 0))
    def loop():
        while True:
            try: conn, _ = sock.accept()
            except OSError: return
            def one(c=conn):
                try:
                    c.settimeout(5)
                    with ctx.wrap_socket(c, server_side=True) as t: t.recv(1)
                except OSError: pass
            threading.Thread(target=one, daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return sock.getsockname()[1]


class Scan(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory(); d = cls.dir.name
        ck = ec.generate_private_key(ec.SECP256R1()); ca, _ = make(d, "Test CA", ck, days=900, ca=True)
        _, a = make(d, "good", rsa.generate_private_key(65537, 2048), issuer=ca.subject, signer=ck)
        _, b = make(d, "expired", ec.generate_private_key(ec.SECP256R1()), start=-40, days=30)
        cls.good, cls.expired = serve(a), serve(b)
        with socket.create_server(("127.0.0.1", 0)) as s: closed = s.getsockname()[1]
        cls.out = os.path.join(d, "report")
        cls.run_ = subprocess.run([sys.executable, SCRIPT, f"127.0.0.1:{cls.good}", f"127.0.0.1:{cls.expired}", f"127.0.0.1:{closed}", "--timeout", "5", "--out", cls.out], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=180, cwd=d)

    @classmethod
    def tearDownClass(cls): cls.dir.cleanup()

    def test_runs(self):
        self.assertIn(self.run_.returncode, (0, 1, 2), self.run_.stderr); self.assertNotIn("Traceback", self.run_.stderr)

    def test_reports(self):
        with open(self.out + ".json", encoding="utf-8") as f: text = json.dumps(json.load(f))
        for want in ("good", "expired", "Test CA", "2048", "P-256"): self.assertIn(want, text)
        with open(self.out + ".csv", encoding="utf-8-sig", newline="") as f: self.assertEqual(len(list(csv.reader(f))), 3)
        with open(self.out + ".html", encoding="utf-8") as f: self.assertIn("expired", f.read())


if __name__ == "__main__": unittest.main()
