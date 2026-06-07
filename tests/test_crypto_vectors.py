import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from smvault.sm3 import sm3_hexdigest  # noqa: E402
from smvault.sm4 import decrypt_block, encrypt_block  # noqa: E402


class CryptoVectorTest(unittest.TestCase):
    def test_sm3_abc(self):
        self.assertEqual(
            sm3_hexdigest(b"abc"),
            "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0",
        )

    def test_sm4_known_vector(self):
        key = bytes.fromhex("0123456789abcdeffedcba9876543210")
        plain = bytes.fromhex("0123456789abcdeffedcba9876543210")
        cipher = bytes.fromhex("681edf34d206965e86b3e94f536e4246")
        self.assertEqual(encrypt_block(plain, key), cipher)
        self.assertEqual(decrypt_block(cipher, key), plain)


if __name__ == "__main__":
    unittest.main()

