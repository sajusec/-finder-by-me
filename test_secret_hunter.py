import unittest
from secret_hunter_v3 import shannon_entropy, scan_text, Finding

class TestSecretHunter(unittest.TestCase):
    def test_shannon_entropy_empty(self):
        self.assertEqual(shannon_entropy(""), 0.0)

    def test_shannon_entropy_uniform(self):
        self.assertEqual(shannon_entropy("AAAAAA"), 0.0)

    def test_shannon_entropy_known_values(self):
        # 4 distinct characters equally distributed -> entropy = log2(4) = 2.0
        self.assertEqual(shannon_entropy("ABCD"), 2.0)

    def test_shannon_entropy_caching(self):
        # Ensure cached calls return the same result
        res1 = shannon_entropy("random_string_12345")
        res2 = shannon_entropy("random_string_12345")
        self.assertEqual(res1, res2)
        info = shannon_entropy.cache_info()
        self.assertGreaterEqual(info.hits, 1)

    def test_scan_text_detects_secrets(self):
        sample_text = 'token = "ghp_1234567890abcdefghijklmnopqrstuvwxyz"'
        findings = scan_text(sample_text, "http://example.com/test.js")
        self.assertTrue(any(f.name == "GitHub PAT (classic)" for f in findings))

if __name__ == "__main__":
    unittest.main()
