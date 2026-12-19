import unittest
from aegisweft.utils import normalize_domain, in_scope

class UtilsTests(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(normalize_domain("HTTPS://Example.COM/path"), "example.com")
    def test_scope(self):
        self.assertTrue(in_scope("a.example.com", "example.com"))
        self.assertFalse(in_scope("example.com.attacker.test", "example.com"))

if __name__ == "__main__":
    unittest.main()
