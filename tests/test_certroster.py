"""Starts real TLS servers on this computer and checks what certroster reports about them.  python tests/test_certroster.py"""
import csv, datetime as dt, ipaddress, json, os, socket, ssl, subprocess, sys, tempfile, threading, unittest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import certroster as app

SCRIPT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "certroster.py")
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


def der(cn, key, issuer=None, signer=None, start=NOW - dt.timedelta(days=1), end=NOW + dt.timedelta(days=300), org="", ca=False):
    def name(cn, org): return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)] + ([x509.NameAttribute(NameOID.ORGANIZATION_NAME, org)] if org else []))
    subject = name(cn, org)
    return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer or subject).public_key(key.public_key()).serial_number(77)
            .not_valid_before(start).not_valid_after(end).add_extension(x509.BasicConstraints(ca, None), True).sign(signer or key, hashes.SHA256()))


def look(*certs, port=443):
    raw = [c if isinstance(c, bytes) else c.public_bytes(ser.Encoding.DER) for c in certs]
    return app.analyse("192.0.2.5", port, raw, "TLSv1.3", "", "No", {}, now=NOW)


def codes(row): return {i["code"] for i in row["issues"]}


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


class Rules(unittest.TestCase):
    rsa = rsa.generate_private_key(65537, 2048)
    p256 = ec.generate_private_key(ec.SECP256R1())

    def test_device_made(self):
        cam = look(der("camera.ubnt.dev", self.p256, org="Ubiquiti Networks Inc.", end=NOW + dt.timedelta(days=36000)))
        self.assertEqual(codes(cam), {"device_made"}); self.assertTrue(cam["device_maker"])
        own = look(der("intranet", self.p256, end=NOW + dt.timedelta(days=3000)))
        self.assertEqual(codes(own), {"small_curve", "self_signed", "long_life"}); self.assertEqual(own["device_maker"], "")
        desk = der("DESK-1", self.rsa, end=NOW + dt.timedelta(days=182))
        self.assertEqual(look(desk, port=3389)["device_maker"], "Windows Remote Desktop"); self.assertEqual(look(desk)["device_maker"], "")

    def test_weak_device_still_reported(self):
        row = look(der("ILO1", rsa.generate_private_key(65537, 1024), org="Hewlett-Packard Company"))
        self.assertIn("weak_key", codes(row)); self.assertIn("device_made", codes(row))

    def test_ca_expiry_only_when_near(self):
        def under(days):
            ca = der("Our CA", self.rsa, end=NOW + dt.timedelta(days=days), ca=True)
            return codes(look(der("host", self.p256, issuer=ca.subject, signer=self.rsa, end=NOW + dt.timedelta(days=9000)), ca))
        self.assertIn("ca_expiring", under(200)); self.assertNotIn("ca_expiring", under(4000))

    def test_no_expiry_date(self):
        row = look(der("forever", self.rsa, end=dt.datetime(9999, 12, 31, 23, 59, 59, tzinfo=dt.timezone.utc)))
        self.assertIn("No expiry date", [i["text"] for i in row["issues"]])
        with tempfile.TemporaryDirectory() as d:
            app.write_html(os.path.join(d, "r.html"), [row], [], "t")
            with open(os.path.join(d, "r.html"), encoding="utf-8") as f: self.assertIn("No expiry date</span><small></small>", f.read())

    def test_nonstandard_certificate(self):
        good = der("odd-device", self.rsa).public_bytes(ser.Encoding.DER)
        tbs, _ = app.der_part(good, app.der_part(good, 0)[0])
        body, end = app.der_part(good, 0)[0], app.der_part(good, app.der_part(good, 0)[0])[1]
        pos = app.der_part(good, app.der_part(good, tbs)[1])[1]
        a, b = app.der_part(good, pos)
        bad = app.der_wrap(0x30, app.der_wrap(0x30, good[tbs:pos] + app.der_wrap(0x30, good[a:b] + b"\x05\x00") + good[b:end]) + good[end:])
        with self.assertRaises(ValueError): x509.load_der_x509_certificate(bad)
        row = look(bad)
        self.assertEqual((row["name"], row["key"], row["category"]), ("odd-device", "RSA 2048", "Self-signed")); self.assertIn("nonstandard", codes(row))
        import hashlib; self.assertEqual(row["sha256"], hashlib.sha256(bad).hexdigest())
        for junk in (b"", b"\x30", b"\x30\x82\xff\xff", bad[:200], os.urandom(300)):
            with self.assertRaises(ValueError): app.read_cert(junk)

    def test_suggests_real_network(self):
        net, note = app.my_network(); size = ipaddress.ip_network(net).prefixlen
        print("suggested", net, note, "mask", app.my_netmask(net.split("/")[0]) or ""); self.assertTrue(22 <= size <= 30)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s: s.connect(("192.0.2.1", 9)); mine = s.getsockname()[0]
        self.assertRegex(app.my_netmask(mine), r"^255\.")

    def test_sends_nothing_out(self):
        with open(SCRIPT, encoding="utf-8") as f: code = f.read()
        for bad in ("urllib", "requests", "http.client", "subprocess", "os.system", "eval(", "exec(", "base64", "pickle"): self.assertNotIn(bad, code)


if __name__ == "__main__": unittest.main()
