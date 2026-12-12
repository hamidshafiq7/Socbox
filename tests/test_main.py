import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import main as core


class CoreTests(unittest.TestCase):
    def test_caesar_roundtrip(self):
        self.assertEqual(core.caesar_cipher("Hello, World!", 3), "Khoor, Zruog!")
        self.assertEqual(core.caesar_cipher("Khoor, Zruog!", -3), "Hello, World!")

    def test_caesar_large_shift(self):
        self.assertEqual(core.caesar_cipher("abc", 26 * 1000 + 1), "bcd")

    def test_caesar_rejects_bool(self):
        with self.assertRaises(ValueError):
            core.caesar_cipher("a", True)

    def test_bruteforce_count(self):
        self.assertEqual(len(core.caesar_bruteforce("Khoor")), 25)

    def test_hashes(self):
        self.assertEqual(core.hash_text("abc", "md5"), "900150983cd24fb0d6963f7d28e17f72")
        self.assertEqual(core.hash_text("abc", "sha256"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        with self.assertRaises(ValueError):
            core.hash_text("abc", "nope")

    def test_evaluate_security_headers_grade_a(self):
        sample = {
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "Content-Security-Policy": "default-src 'self'",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "geolocation=()",
        }
        res = core.evaluate_security_headers(sample, is_https=True)
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["grade"], "A")
        self.assertEqual(res["info_leaks"], [])

    def test_evaluate_security_headers_missing_and_leaks(self):
        res = core.evaluate_security_headers({"Server": "Apache/2.4", "X-Powered-By": "PHP/8.1"}, is_https=True)
        self.assertEqual(res["score"], 0)
        self.assertEqual(res["grade"], "F")
        self.assertEqual(len(res["info_leaks"]), 2)

    def test_evaluate_security_headers_frame_ancestors_fallback(self):
        sample = {
            "Strict-Transport-Security": "max-age=63072000",
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin",
            "Permissions-Policy": "camera=()",
        }
        res = core.evaluate_security_headers(sample, is_https=True)
        self.assertEqual(res["score"], 100)
        xfo = next(h for h in res["headers"] if h["name"] == "X-Frame-Options")
        self.assertEqual(xfo["status"], "pass")

    def test_summarize_cert(self):
        cert = {
            "subject": ((("commonName", "example.com"),),),
            "issuer": ((("organizationName", "Let's Encrypt"),),),
            "notBefore": "Jan  1 00:00:00 2026 GMT",
            "notAfter": "Dec 31 23:59:59 2027 GMT",
            "subjectAltName": (("DNS", "example.com"), ("DNS", "www.example.com")),
        }
        tls = core._summarize_cert(cert, "TLSv1.3", ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256), verified=True)
        self.assertEqual(tls["protocol"], "TLSv1.3")
        self.assertEqual(tls["subject"], "example.com")
        self.assertEqual(tls["issuer"], "Let's Encrypt")
        self.assertEqual(tls["san_count"], 2)
        self.assertIsNotNone(tls["days_remaining"])

    def test_headers_blocks_private_and_invalid_urls(self):
        for bad in ("http://127.0.0.1", "https://192.168.1.1", "http://10.0.0.5", "ftp://example.com", ""):
            with self.assertRaises(ValueError):
                core.inspect_security_headers(bad)

    def test_phishing_flags(self):
        r = core.scan_phishing_url("http://user:pw@xn--login-secure.example/verify?next=x")
        self.assertEqual(r["risk"], "High")
        self.assertTrue(r["reasons"])

    def test_phishing_low(self):
        self.assertEqual(core.scan_phishing_url("https://example.com")["risk"], "Low signal")

    def test_phishing_rejects_spaces(self):
        with self.assertRaises(ValueError):
            core.scan_phishing_url("https://exa mple.com")

    def test_port_spec(self):
        self.assertEqual(core.parse_port_spec("80,443,8000-8002"), [80, 443, 8000, 8001, 8002])
        with self.assertRaises(ValueError):
            core.parse_port_spec("1-500")
        with self.assertRaises(ValueError):
            core.parse_port_spec("0")

    def test_scan_blocks_public_and_dns(self):
        for target in ("8.8.8.8", "example.com", "10.0.0.0/8", "224.0.0.1"):
            with self.assertRaises(ValueError):
                core.scan_ports(target, "80")

    def test_scan_localhost_returns_shape(self):
        r = core.scan_ports("localhost", "1", 0.1)
        self.assertEqual(r["checked"], 1)
        self.assertIn("open_ports", r)


if __name__ == "__main__":
    unittest.main()
