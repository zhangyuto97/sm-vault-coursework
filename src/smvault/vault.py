"""文件库的核心实现，包括 vault.json 的数据结构定义、文件记录结构、加密和认证流程，以及文件的添加、列出、导出和删除等功能。
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .crypto import (
    DEFAULT_KDF_ITERATIONS,
    canonical_json,
    derive_audit_key,
    derive_file_keys,
    derive_index_key,
    derive_root_key,
    mac_hex,
    random_bytes,
    verify_hex_mac,
)
from .sm4 import ctr_crypt


VERSION = 1
VAULT_JSON = "vault.json"
OBJECT_DIR = "objects"


class VaultError(Exception):
    """Raised for expected vault operation errors."""


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _vault_file(vault_dir: Path) -> Path:
    return vault_dir / VAULT_JSON


def _object_dir(vault_dir: Path) -> Path:
    return vault_dir / OBJECT_DIR


def _object_path(vault_dir: Path, record: dict[str, Any]) -> Path:
    return vault_dir / record["object"]


def _load_json(vault_dir: Path) -> dict[str, Any]:
    path = _vault_file(vault_dir)
    if not path.exists():
        raise VaultError(f"vault not found: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


# 保存 vault 数据结构到 vault.json 文件中。
def _save_json(vault_dir: Path, data: dict[str, Any]) -> None:
    path = _vault_file(vault_dir)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


# 定义 index_tag 保护的内容。
def _index_payload(data: dict[str, Any]) -> dict[str, Any]:
    return {
        "version": data["version"],
        "vault_id": data["vault_id"],
        "kdf": data["kdf"],
        "files": data["files"],
        "audit": data["audit"],
    }


# 计算 vault.json 的整体认证标签。
def _index_tag(data: dict[str, Any], root_key: bytes) -> str:
    key = derive_index_key(root_key)
    return mac_hex(key, canonical_json(_index_payload(data)))


# 检查 vault.json 是否被篡改，并验证用户密码是否正确。
def _verify_index(data: dict[str, Any], root_key: bytes) -> None:
    expected = data.get("index_tag", "")
    key = derive_index_key(root_key)
    if not verify_hex_mac(key, canonical_json(_index_payload(data)), expected):
        raise VaultError("password is wrong, or vault.json has been modified")


# 计算审计记录标签。
def _audit_tag(root_key: bytes, record: dict[str, Any]) -> str:
    return mac_hex(derive_audit_key(root_key), canonical_json(record))


# 审计日志，即操作记录，采用链式结构保存。
def _append_audit(
    data: dict[str, Any],
    root_key: bytes,
    action: str,
    file_id: str | None = None,
    detail: dict[str, Any] | None = None,
) -> None:
    prev = data["audit"][-1]["tag"] if data["audit"] else "0" * 64
    record = {
        "seq": len(data["audit"]) + 1,
        "time": _now(),
        "action": action,
        "file_id": file_id,
        "detail": detail or {},
        "prev": prev,
    }
    record["tag"] = _audit_tag(root_key, record)
    data["audit"].append(record)


# 验证审计链的完整性，检查每条记录的 prev 和 tag 是否正确。
def _verify_audit_chain(data: dict[str, Any], root_key: bytes) -> list[str]:
    issues: list[str] = []
    prev = "0" * 64
    for index, record in enumerate(data.get("audit", []), start=1):
        if record.get("seq") != index:
            issues.append(f"audit entry {index}: sequence number is wrong")
        if record.get("prev") != prev:
            issues.append(f"audit entry {index}: previous tag does not match")

        record_without_tag = dict(record)
        tag = record_without_tag.pop("tag", "")
        if _audit_tag(root_key, record_without_tag) != tag:
            issues.append(f"audit entry {index}: tag check failed")
        prev = tag
    return issues


def _record_without_tag(record: dict[str, Any]) -> dict[str, Any]:
    result = dict(record)
    result.pop("tag", None)
    return result


def _file_mac_payload(record: dict[str, Any], ciphertext: bytes) -> bytes:
    return canonical_json(_record_without_tag(record)) + b"\x00SMVAULT-CIPHERTEXT\x00" + ciphertext


# 列出未被删除的文件。
def _active_records(data: dict[str, Any]) -> list[dict[str, Any]]:
    return [record for record in data["files"] if not record.get("deleted", False)]


def _derive_root_from_data(data: dict[str, Any], password: str) -> bytes:
    kdf = data["kdf"]
    return derive_root_key(password, bytes.fromhex(kdf["salt"]), int(kdf["iterations"]))


def load_vault(vault_dir: str | Path, password: str) -> tuple[dict[str, Any], bytes]:
    vault_path = Path(vault_dir)
    data = _load_json(vault_path)
    if data.get("version") != VERSION:
        raise VaultError(f"unsupported vault version: {data.get('version')}")
    root_key = _derive_root_from_data(data, password)
    _verify_index(data, root_key)
    return data, root_key


# 初始化一个新的保险库，生成 vault.json 和 objects/ 目录，并返回 vault 数据结构。
def init_vault(
    vault_dir: str | Path,
    password: str,
    iterations: int = DEFAULT_KDF_ITERATIONS,
    force: bool = False,
) -> dict[str, Any]:
    vault_path = Path(vault_dir)
    if _vault_file(vault_path).exists() and not force:
        raise VaultError("vault already exists; use --force only if you really want to reinitialize it")

    vault_path.mkdir(parents=True, exist_ok=True)
    _object_dir(vault_path).mkdir(parents=True, exist_ok=True)

    salt = random_bytes(16)
    data: dict[str, Any] = {
        "version": VERSION,
        "vault_id": random_bytes(16).hex(),
        "kdf": {
            "name": "PBKDF2-HMAC-SM3",
            "salt": salt.hex(),
            "iterations": iterations,
        },
        "files": [],
        "audit": [],
        "index_tag": "",
    }
    root_key = derive_root_key(password, salt, iterations)
    _append_audit(data, root_key, "init", detail={"iterations": iterations})
    data["index_tag"] = _index_tag(data, root_key)
    _save_json(vault_path, data)
    return data


def _encrypt_metadata(metadata: dict[str, Any], meta_key: bytes, nonce: bytes) -> str:
    return ctr_crypt(canonical_json(metadata), meta_key, nonce).hex()


def _decrypt_metadata(record: dict[str, Any], root_key: bytes) -> dict[str, Any]:
    file_id = bytes.fromhex(record["file_id"])
    file_salt = bytes.fromhex(record["file_salt"])
    _, meta_key, _ = derive_file_keys(root_key, file_id, file_salt)
    plain = ctr_crypt(bytes.fromhex(record["metadata"]), meta_key, bytes.fromhex(record["meta_nonce"]))
    return json.loads(plain.decode("utf-8"))


# 向文件库中添加一个新文件，返回新文件的记录和解密后的元数据。
def add_file(vault_dir: str | Path, password: str, source: str | Path, note: str = "") -> dict[str, Any]:
    # 检查原文件是否存在。
    vault_path = Path(vault_dir)
    source_path = Path(source)
    if not source_path.is_file():
        raise VaultError(f"source file not found: {source_path}")

    # 加载 vault 数据和根密钥。
    data, root_key = load_vault(vault_path, password)

    # 生成原文件有关的随机参数。
    plaintext = source_path.read_bytes()
    file_id_bytes = random_bytes(16)
    file_salt = random_bytes(16)
    nonce = random_bytes(16)
    meta_nonce = random_bytes(16)

    # 生成三个派生密钥：内容加密密钥、元数据加密密钥、文件认证密钥。
    enc_key, meta_key, mac_key = derive_file_keys(root_key, file_id_bytes, file_salt)

    # 组织元数据。
    metadata = {
        "name": source_path.name,
        "original_path": str(source_path.resolve()),
        "note": note,
        "size": len(plaintext),
        "added_at": _now(),
    }

    # 使用 SM4-CTR 得到密文。
    ciphertext = ctr_crypt(plaintext, enc_key, nonce)

    # 构造文件记录 record。
    file_id = file_id_bytes.hex()
    object_rel = f"{OBJECT_DIR}/{file_id}.bin"
    record = {
        "file_id": file_id,
        "object": object_rel,
        "file_salt": file_salt.hex(),
        "nonce": nonce.hex(),
        "meta_nonce": meta_nonce.hex(),
        "metadata": _encrypt_metadata(metadata, meta_key, meta_nonce),
        "size": len(plaintext),
        "stored_size": len(ciphertext),
        "created_at": metadata["added_at"],
        "deleted": False,
    }

    # 使用 HMAC-SM3 计算文件认证标签，并将其添加到 record 中。
    record["tag"] = mac_hex(mac_key, _file_mac_payload(record, ciphertext))

    # 写入密文文件。
    object_path = vault_path / object_rel
    object_path.parent.mkdir(parents=True, exist_ok=True)
    object_path.write_bytes(ciphertext)

    # 更新 vault.json。
    data["files"].append(record)
    _append_audit(data, root_key, "add", file_id, {"size": len(plaintext)})
    data["index_tag"] = _index_tag(data, root_key)
    _save_json(vault_path, data)

    return {"record": record, "metadata": metadata}


# 列出文件库当前有效文件，解密元数据进行显示。
def list_files(vault_dir: str | Path, password: str) -> list[dict[str, Any]]:
    data, root_key = load_vault(vault_dir, password)
    result = []
    for record in _active_records(data):
        result.append({"record": record, "metadata": _decrypt_metadata(record, root_key)})
    return result


# 遍历未删除文件，找到要导出的文件记录。
def _resolve_record(data: dict[str, Any], root_key: bytes, selector: str) -> tuple[dict[str, Any], dict[str, Any]]:
    matches = []
    for record in _active_records(data):
        metadata = _decrypt_metadata(record, root_key)
        if record["file_id"].startswith(selector) or metadata["name"] == selector:
            matches.append((record, metadata))

    if not matches:
        raise VaultError(f"file not found in vault: {selector}")
    if len(matches) > 1:
        raise VaultError("selector is ambiguous; please use a longer file id prefix")
    return matches[0]


# 验证一个文件记录的完整性。
def _verify_file_record(vault_path: Path, root_key: bytes, record: dict[str, Any]) -> list[str]:
    if record.get("deleted", False):
        return []

    issues: list[str] = []
    object_path = _object_path(vault_path, record)
    if not object_path.exists():
        return [f"{record['file_id'][:12]}: encrypted object is missing"]

    ciphertext = object_path.read_bytes()
    file_id = bytes.fromhex(record["file_id"])
    file_salt = bytes.fromhex(record["file_salt"])
    _, _, mac_key = derive_file_keys(root_key, file_id, file_salt)
    if not verify_hex_mac(mac_key, _file_mac_payload(record, ciphertext), record.get("tag", "")):
        issues.append(f"{record['file_id'][:12]}: file tag check failed")
    return issues


# 检查文件库是否完整、是否被篡改。
def verify_vault(vault_dir: str | Path, password: str) -> tuple[bool, list[str]]:
    vault_path = Path(vault_dir)
    try:
        data, root_key = load_vault(vault_path, password)
    except Exception as exc:
        return False, [str(exc)]

    # 校验审计链。
    issues = _verify_audit_chain(data, root_key)

    # 校验每个未删除文件的完整性。
    for record in _active_records(data):
        issues.extend(_verify_file_record(vault_path, root_key, record))

    # 返回校验是否通过，以及发现的问题列表。
    return len(issues) == 0, issues


# 从保密文件库导出并解密一个文件。
def extract_file(
    vault_dir: str | Path,
    password: str,
    selector: str,
    output: str | Path | None = None,
    force: bool = False,
) -> Path:
    # 加载文件库并验证密码。
    vault_path = Path(vault_dir)
    data, root_key = load_vault(vault_path, password)

    # 找到要导出文件的记录。
    record, metadata = _resolve_record(data, root_key, selector)

    # 做完整性校验。
    issues = _verify_file_record(vault_path, root_key, record)
    if issues:
        raise VaultError("; ".join(issues))

    # 读取密文并派生解密密钥。
    object_path = _object_path(vault_path, record)
    ciphertext = object_path.read_bytes()
    file_id = bytes.fromhex(record["file_id"])
    file_salt = bytes.fromhex(record["file_salt"])
    enc_key, _, _ = derive_file_keys(root_key, file_id, file_salt)

    # 用 SM4-CTR 解密得到明文数据。
    plaintext = ctr_crypt(ciphertext, enc_key, bytes.fromhex(record["nonce"]))

    # 确定输出路径。
    if output is None:
        target = Path(metadata["name"])
    else:
        target = Path(output)
        if target.exists() and target.is_dir():
            target = target / metadata["name"]

    # 防止误覆盖。
    if target.exists() and not force:
        raise VaultError(f"output file already exists: {target}")

    # 写出明文数据到目标路径。
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(plaintext)

    # 写入审计记录并更新 vault.json。
    _append_audit(data, root_key, "extract", record["file_id"], {"output": str(target)})
    data["index_tag"] = _index_tag(data, root_key)
    _save_json(vault_path, data)
    return target


def delete_file(vault_dir: str | Path, password: str, selector: str) -> str:
    vault_path = Path(vault_dir)
    data, root_key = load_vault(vault_path, password)
    record, metadata = _resolve_record(data, root_key, selector)

    object_path = _object_path(vault_path, record)
    if object_path.exists():
        object_path.unlink()

    record["deleted"] = True
    record["deleted_at"] = _now()
    _append_audit(data, root_key, "delete", record["file_id"])
    data["index_tag"] = _index_tag(data, root_key)
    _save_json(vault_path, data)
    return record["file_id"]
