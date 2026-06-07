from __future__ import annotations

import shutil
import sys
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from smvault.vault import add_file, extract_file, init_vault, list_files, verify_vault  # noqa: E402


def main() -> int:
    password = "ustc-demo-password"
    workspace = ROOT / "demo_workspace"
    if workspace.exists():
        shutil.rmtree(workspace, ignore_errors=True)
    if workspace.exists():
        workspace = ROOT / f"demo_workspace_{time.time_ns()}"

    vault = workspace / "vault"
    out_dir = workspace / "out"
    sample = ROOT / "examples" / "sample_notes.txt"

    workspace.mkdir()
    out_dir.mkdir()

    print("[1] init vault")
    init_vault(vault, password, iterations=200)

    print("[2] add sample file")
    added = add_file(vault, password, sample, note="demo file")
    file_id = added["record"]["file_id"]
    print(f"    file id: {file_id}")

    print("[3] list files")
    for item in list_files(vault, password):
        print(f"    {item['record']['file_id'][:12]}  {item['metadata']['name']}")

    print("[4] verify vault")
    ok, issues = verify_vault(vault, password)
    print(f"    ok={ok}, issues={issues}")

    print("[5] extract file")
    target = extract_file(vault, password, file_id[:12], output=out_dir)
    print(f"    extracted: {target}")

    print("[6] tamper one byte and verify again")
    object_path = vault / added["record"]["object"]
    data = bytearray(object_path.read_bytes())
    data[0] ^= 0x01
    object_path.write_bytes(bytes(data))
    ok, issues = verify_vault(vault, password)
    print(f"    ok={ok}")
    for issue in issues:
        print(f"    - {issue}")

    print(f"\nDemo files are in: {workspace}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
