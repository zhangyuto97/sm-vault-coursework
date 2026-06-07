"""关于 SM3 哈希函数的实现，以及基于 SM3 的 HMAC 和 PBKDF2-KDF 实现。
"""

from __future__ import annotations

import struct
from typing import Iterable


IV = (
    0x7380166F,
    0x4914B2B9,
    0x172442D7,
    0xDA8A0600,
    0xA96F30BC,
    0x163138AA,
    0xE38DEE4D,
    0xB0FB0E4E,
)

BLOCK_SIZE = 64
DIGEST_SIZE = 32
MASK32 = 0xFFFFFFFF


# 32 位循环左移，SM3 的置换函数和轮函数都会用到。
def _rotl(x: int, n: int) -> int:
    n %= 32
    return ((x << n) & MASK32) | (x >> (32 - n))


# 预先计算每一轮用到的 T_j <<< j，减少压缩函数中的重复计算。
T_ROT = tuple(_rotl(0x79CC4519 if j <= 15 else 0x7A879D8A, j) for j in range(64))


# SM3 置换函数 P0，用于压缩函数中更新状态字。
def _p0(x: int) -> int:
    return x ^ _rotl(x, 9) ^ _rotl(x, 17)


# SM3 置换函数 P1，用于消息扩展。
def _p1(x: int) -> int:
    return x ^ _rotl(x, 15) ^ _rotl(x, 23)


# 布尔函数 FF_j，前 16 轮和后 48 轮定义不同。
def _ff(x: int, y: int, z: int, j: int) -> int:
    if j <= 15:
        return x ^ y ^ z
    return (x & y) | (x & z) | (y & z)


# 布尔函数 GG_j，前 16 轮和后 48 轮定义不同。
def _gg(x: int, y: int, z: int, j: int) -> int:
    if j <= 15:
        return x ^ y ^ z
    return (x & y) | ((~x) & z)


# SM3 轮常量 T_j。
def _t(j: int) -> int:
    return 0x79CC4519 if j <= 15 else 0x7A879D8A


# 按 SM3 规范进行消息填充：
# 先补 1，再补若干 0，最后追加原消息的 64 位长度。
def _padding(message: bytes) -> bytes:
    bit_len = len(message) * 8
    padded = bytearray(message)
    padded.append(0x80)
    while (len(padded) % 64) != 56:
        padded.append(0)
    padded.extend(bit_len.to_bytes(8, "big"))
    return bytes(padded)


# 将字节串按固定大小切块，用于逐个处理 512 位分组。
def _chunks(data: bytes, size: int) -> Iterable[bytes]:
    for i in range(0, len(data), size):
        yield data[i : i + size]


# SM3 压缩函数 CF。
# 输入当前 8 个状态字和一个 512 位消息分组，输出新的 8 个状态字。
def _compress(v: tuple[int, ...], block: bytes) -> tuple[int, ...]:
    rotl = _rotl
    mask = MASK32

    # 消息扩展：先把 512 位分组拆成 16 个字，再扩展到 68 个字。
    w = list(struct.unpack(">16I", block))
    for j in range(16, 68):
        x = w[j - 16] ^ w[j - 9] ^ rotl(w[j - 3], 15)
        value = x ^ rotl(x, 15) ^ rotl(x, 23)
        value ^= rotl(w[j - 13], 7) ^ w[j - 6]
        w.append(value & mask)

    a, b, c, d, e, f, g, h = v

    # 前 16 轮使用异或形式的 FF/GG。
    for j in range(16):
        a12 = rotl(a, 12)
        ss1 = rotl((a12 + e + T_ROT[j]) & mask, 7)
        ss2 = ss1 ^ a12
        tt1 = ((a ^ b ^ c) + d + ss2 + (w[j] ^ w[j + 4])) & mask
        tt2 = ((e ^ f ^ g) + h + ss1 + w[j]) & mask
        d = c
        c = rotl(b, 9)
        b = a
        a = tt1
        h = g
        g = rotl(f, 19)
        f = e
        e = (tt2 ^ rotl(tt2, 9) ^ rotl(tt2, 17)) & mask

    # 后 48 轮使用多数函数和选择函数，扩散性更强。
    for j in range(16, 64):
        a12 = rotl(a, 12)
        ss1 = rotl((a12 + e + T_ROT[j]) & mask, 7)
        ss2 = ss1 ^ a12
        tt1 = (((a & b) | (a & c) | (b & c)) + d + ss2 + (w[j] ^ w[j + 4])) & mask
        tt2 = (((e & f) | ((~e) & g)) + h + ss1 + w[j]) & mask
        d = c
        c = rotl(b, 9)
        b = a
        a = tt1
        h = g
        g = rotl(f, 19)
        f = e
        e = (tt2 ^ rotl(tt2, 9) ^ rotl(tt2, 17)) & mask

    return (
        a ^ v[0],
        b ^ v[1],
        c ^ v[2],
        d ^ v[3],
        e ^ v[4],
        f ^ v[5],
        g ^ v[6],
        h ^ v[7],
    )


# 对任意长度数据计算 SM3 摘要，返回 32 字节二进制结果。
def sm3_hash(data: bytes) -> bytes:
    """Return the 32-byte SM3 digest for *data*."""

    state = IV
    for block in _chunks(_padding(data), BLOCK_SIZE):
        state = _compress(state, block)
    return b"".join(word.to_bytes(4, "big") for word in state)


# 返回十六进制摘要，主要用于测试向量和人工查看。
def sm3_hexdigest(data: bytes) -> str:
    return sm3_hash(data).hex()


# 基于 SM3 的 HMAC 结构，用于认证和 KDF。
# 当密钥过长时先哈希压缩到 32 字节，再补零到 SM3 分组长度。
def hmac_sm3(key: bytes, data: bytes) -> bytes:
    """HMAC construction using SM3 as the compression hash."""

    if len(key) > BLOCK_SIZE:
        key = sm3_hash(key)
    key = key.ljust(BLOCK_SIZE, b"\x00")
    o_key_pad = bytes(b ^ 0x5C for b in key)
    i_key_pad = bytes(b ^ 0x36 for b in key)
    return sm3_hash(o_key_pad + sm3_hash(i_key_pad + data))


# PBKDF2 风格的口令派生函数。
# 通过多轮 HMAC-SM3 增加离线猜测口令的成本，输出指定长度密钥材料。
def pbkdf2_hmac_sm3(password: bytes, salt: bytes, iterations: int, dklen: int = 32) -> bytes:
    """
    该函数用于从用户密码和盐值生成密钥。
    """

    if iterations <= 0:
        raise ValueError("iterations must be positive")
    blocks = []
    block_index = 1
    # 生成足够的块来满足 dklen 的要求。
    while len(b"".join(blocks)) < dklen:
        u = hmac_sm3(password, salt + block_index.to_bytes(4, "big"))
        t = bytearray(u)
        for _ in range(1, iterations):
            u = hmac_sm3(password, u)
            for i, b in enumerate(u):
                # 将每次迭代的结果 XOR 到 t 中。
                t[i] ^= b
        blocks.append(bytes(t))
        block_index += 1
    return b"".join(blocks)[:dklen]
