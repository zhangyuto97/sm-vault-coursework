import os
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
DEFAULT_TMP = Path("C:/tmp") if Path("C:/tmp").exists() else Path(tempfile.gettempdir())
TMP_ROOT = Path(os.environ.get("SMVAULT_TEST_TMP", str(DEFAULT_TMP))) / "smvault-course-tests"
TMP_ROOT.mkdir(parents=True, exist_ok=True)

from smvault.vault import add_file, extract_file, init_vault, list_files, verify_vault  # noqa: E402


class VaultFlowTest(unittest.TestCase):
    def test_add_list_extract_verify_and_tamper(self):
        password = "course-demo-password"
        with tempfile.TemporaryDirectory(dir=TMP_ROOT) as tmp:
            root = Path(tmp)
            source = root / "note.txt"
            source.write_text("hello SM vault\n", encoding="utf-8")
            vault = root / "vault"

            init_vault(vault, password, iterations=20)
            added = add_file(vault, password, source, note="unit test")
            rows = list_files(vault, password)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["metadata"]["name"], "note.txt")

            out_dir = root / "out"
            extracted = extract_file(vault, password, added["record"]["file_id"][:12], output=out_dir)
            self.assertEqual(extracted.read_text(encoding="utf-8"), "hello SM vault\n")

            ok, issues = verify_vault(vault, password)
            self.assertTrue(ok, issues)

            object_path = vault / added["record"]["object"]
            data = bytearray(object_path.read_bytes())
            data[0] ^= 0x01
            object_path.write_bytes(bytes(data))

            ok, issues = verify_vault(vault, password)
            self.assertFalse(ok)
            self.assertTrue(any("tag check failed" in issue for issue in issues))

    def test_wrong_password_fails(self):
        with tempfile.TemporaryDirectory(dir=TMP_ROOT) as tmp:
            root = Path(tmp)
            vault = root / "vault"
            init_vault(vault, "right-password", iterations=20)
            ok, issues = verify_vault(vault, "wrong-password")
            self.assertFalse(ok)
            self.assertTrue(issues)


if __name__ == "__main__":
    unittest.main()
