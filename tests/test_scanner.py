"""Regression tests for the local heuristic engine. No network or MongoDB."""
import base64
import unittest
from engine import scanner


class ScannerTests(unittest.TestCase):
    def scan_bytes(self, data):
        return scanner.run("file", base64.b64encode(data).decode("ascii"))

    def test_empty_entropy(self):
        self.assertEqual(scanner.entropy(b""), 0.0)
        self.assertEqual(scanner.entropy(b"aaaa"), 0.0)

    def test_balanced_entropy(self):
        self.assertAlmostEqual(scanner.entropy(b"abab"), 1.0)

    def test_benign_file(self):
        self.assertEqual(self.scan_bytes(b"Hello from a sample file"),
                         {"score": 0, "verdict": "clean", "findings": []})

    def test_harmless_test_signature(self):
        result = self.scan_bytes(b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE")
        self.assertEqual(result["score"], 100)
        self.assertEqual(result["verdict"], "malicious")
        self.assertIn("EICAR antivirus test string",
                      [finding["rule"] for finding in result["findings"]])

    def test_executable_header_is_not_proof_of_malware(self):
        result = self.scan_bytes(b"MZ synthetic header")
        self.assertEqual(result["score"], 10)
        self.assertEqual(result["verdict"], "clean")

    def test_plain_https_url(self):
        self.assertEqual(scanner.run("url", "https://example.com")["score"], 0)

    def test_raw_ip_url_is_suspicious(self):
        result = scanner.run("url", "https://192.0.2.1/")
        self.assertEqual(result["score"], 35)
        self.assertEqual(result["verdict"], "suspicious")

    def test_benign_message(self):
        self.assertEqual(scanner.run("text", "See you at the library.")["score"], 0)

    def test_suspicious_message(self):
        result = scanner.run("text", "Urgent: send your OTP immediately.")
        self.assertEqual(result["score"], 50)
        self.assertEqual(result["verdict"], "suspicious")

    def test_score_is_capped(self):
        result = scanner.run("text", "Urgent bank refund: enter OTP at https://192.0.2.1/")
        self.assertEqual(result["score"], 100)
        self.assertEqual(result["verdict"], "malicious")


if __name__ == "__main__":
    unittest.main()
