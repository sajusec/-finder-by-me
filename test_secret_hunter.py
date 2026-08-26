import unittest
import time
import secret_hunter_v3

class TestSecretHunter(unittest.TestCase):
    def test_shannon_entropy(self):
        # High entropy string
        h = secret_hunter_v3.shannon_entropy("a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6")
        self.assertGreater(h, 4.0)

        # Low entropy string
        l = secret_hunter_v3.shannon_entropy("aaaaaaaaaaaaaaaaaaaaaaaaa")
        self.assertEqual(l, 0.0)

        # Empty string
        self.assertEqual(secret_hunter_v3.shannon_entropy(""), 0.0)

    def test_is_false_positive(self):
        fp, reason = secret_hunter_v3.is_false_positive("your_api_key_here")
        self.assertTrue(fp)
        self.assertEqual(reason, "known_placeholder_value")

        fp, reason = secret_hunter_v3.is_false_positive("pk_test_TYooMQauvdEDq54NiTphI7jx")
        self.assertTrue(fp)
        self.assertEqual(reason, "known_vendor_demo_key")

        fp, _ = secret_hunter_v3.is_false_positive("ghp_1234567890abcdefghijklmnopqrstuvwxyz123456")
        self.assertFalse(fp)

    def test_scan_text_detections(self):
        text = '''
        const config = {
            github: "ghp_1234567890abcdefghijklmnopqrstuvwxyz123456",
            google: "AIzaSyB1234567890abcdefghijklmnopqrstuv"
        };
        '''
        findings = secret_hunter_v3.scan_text(text, "http://example.com/config.js")
        finding_names = [f.name for f in findings]
        self.assertIn("GitHub PAT (classic)", finding_names)
        self.assertIn("Google API Key", finding_names)

    def test_performance_benchmark(self):
        minified_line = "var a=1;" + "var hash='1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef';" * 1000
        t0 = time.perf_counter()
        findings = secret_hunter_v3.scan_text(minified_line, "http://example.com/app.min.js")
        t1 = time.perf_counter()
        elapsed = t1 - t0
        print(f"\n[BENCHMARK] scan_text on 400KB minified line took {elapsed:.4f}s")
        # Ensure it runs fast (under 1 second for 400KB minified line)
        self.assertLess(elapsed, 1.0)

if __name__ == "__main__":
    unittest.main()
