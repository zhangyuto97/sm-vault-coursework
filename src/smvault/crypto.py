"""一些加密相关的实用函数,包括密钥派生、MAC 计算和验证等。"""

from __future__ import annotations

import json
import secrets
from typing import Any

from .sm3 import hmac_sm3, pbkdf2_hmac_sm3, sm3_hash


DEFAULT_KDF_ITERATIONS = 200


# 统一封装安全随机数生成，盐值、nonce 和 file_id 都从这里获取。
def random_bytes(length: int) -> bytes:
    return secrets.token_bytes(length)


# 将字典等结构序列化为稳定 JSON 字节串。
# MAC 计算前必须保证同一份数据每次序列化结果一致，否则校验会失败。
def canonical_json(data: Any) -> bytes:
    """Serialize JSON in a stable form before MAC or audit calculation."""

    return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


# 根密钥派生函数，使用 PBKDF2-HMAC-SM3 从用户密码和盐值生成根密钥。
def derive_root_key(password: str, salt: bytes, iterations: int) -> bytes:
    password_bytes = password.encode("utf-8")
    return pbkdf2_hmac_sm3(password_bytes, salt, iterations, dklen=32)


# 按用途标签派生子密钥。
# label 用来区分不同用途，parts 放入 file_id、file_salt 等上下文，避免不同用途密钥混用。
def derive_labeled_key(root_key: bytes, label: str, *parts: bytes, length: int = 32) -> bytes:
    data = label.encode("utf-8")
    for part in parts:
        data += b"\x00" + part

    out = bytearray()
    counter = 1
    while len(out) < length:
        out.extend(hmac_sm3(root_key, data + counter.to_bytes(4, "big")))
        counter += 1
    return bytes(out[:length])


# 为单个文件派生三把密钥：
# enc_key 加密文件内容，meta_key 加密文件名等元数据，mac_key 做完整性认证。
def derive_file_keys(root_key: bytes, file_id: bytes, file_salt: bytes) -> tuple[bytes, bytes, bytes]:
    enc_key = derive_labeled_key(root_key, "file-content-enc", file_id, file_salt, length=16)
    meta_key = derive_labeled_key(root_key, "file-metadata-enc", file_id, file_salt, length=16)
    mac_key = derive_labeled_key(root_key, "file-auth", file_id, file_salt, length=32)
    return enc_key, meta_key, mac_key


# 派生保护 vault.json 索引整体完整性的认证密钥。
def derive_index_key(root_key: bytes) -> bytes:
    return derive_labeled_key(root_key, "vault-index-auth", length=32)


# 派生保护操作审计链的认证密钥。
def derive_audit_key(root_key: bytes) -> bytes:
    return derive_labeled_key(root_key, "vault-audit-auth", length=32)


# 计算 HMAC-SM3，并用十六进制字符串保存，便于写入 JSON。
def mac_hex(key: bytes, data: bytes) -> str:
    return hmac_sm3(key, data).hex()


# 计算普通 SM3 摘要的十六进制表示，主要用于需要展示摘要的场景。
def digest_hex(data: bytes) -> str:
    return sm3_hash(data).hex()


# 校验十六进制 HMAC 标签。
# compare_digest 用于避免普通字符串比较可能带来的时序差异。
def verify_hex_mac(key: bytes, data: bytes, expected_hex: str) -> bool:
    try:
        expected = bytes.fromhex(expected_hex)
    except ValueError:
        return False
    return secrets.compare_digest(hmac_sm3(key, data), expected)
