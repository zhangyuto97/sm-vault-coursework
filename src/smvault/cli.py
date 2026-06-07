"""文件库的命令行接口。"""

from __future__ import annotations

import argparse
import os
import shutil
import time
from getpass import getpass
from pathlib import Path

from .crypto import DEFAULT_KDF_ITERATIONS
from .vault import VaultError, add_file, delete_file, extract_file, init_vault, list_files, verify_vault


# 从命令行参数中读取密码。
def _read_password(args: argparse.Namespace) -> str:
    if getattr(args, "password", None) is not None:
        return args.password
    return getpass("Vault password: ")


# 给每个需要口令的子命令增加统一的 --password 参数。
# 正常演示时可使用更安全的隐藏输入。
def _add_common_password_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--password", help="demo/testing only: pass password on command line")


# 将字节数转换成更适合终端显示的 B/KB/MB/GB 字符串。
def _format_size(size: int) -> str:
    units = ["B", "KB", "MB", "GB"]
    value = float(size)
    for unit in units:
        if value < 1024 or unit == units[-1]:
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024
    return f"{size} B"


# 将 benchmark 参数中的 1K、100K、1M 等写法解析成字节数。
def _parse_size(text: str) -> int:
    text = text.strip().upper()
    if not text:
        raise ValueError("empty size")
    multiplier = 1
    if text.endswith("KB") or text.endswith("K"):
        multiplier = 1024
        text = text.rstrip("B").rstrip("K")
    elif text.endswith("MB") or text.endswith("M"):
        multiplier = 1024 * 1024
        text = text.rstrip("B").rstrip("M")
    elif text.endswith("GB") or text.endswith("G"):
        multiplier = 1024 * 1024 * 1024
        text = text.rstrip("B").rstrip("G")
    return int(float(text) * multiplier)


# init 命令：创建新的文件库目录和 vault.json。
def cmd_init(args: argparse.Namespace) -> int:
    init_vault(args.vault, _read_password(args), iterations=args.iterations, force=args.force)
    print(f"initialized vault: {Path(args.vault)}")
    return 0


# add 命令：把一个明文文件加密后加入文件库。
def cmd_add(args: argparse.Namespace) -> int:
    result = add_file(args.vault, _read_password(args), args.source, note=args.note)
    record = result["record"]
    metadata = result["metadata"]
    print(f"added: {metadata['name']}")
    print(f"file id: {record['file_id']}")
    return 0


# list 命令：输入正确口令后解密元数据，并显示文件列表。
def cmd_list(args: argparse.Namespace) -> int:
    rows = list_files(args.vault, _read_password(args))
    if not rows:
        print("vault is empty")
        return 0

    print(f"{'ID':<14} {'SIZE':>10} {'ADDED':<20} NAME")
    print("-" * 70)
    for item in rows:
        record = item["record"]
        meta = item["metadata"]
        note = f"  # {meta['note']}" if meta.get("note") else ""
        print(f"{record['file_id'][:12]:<14} {_format_size(meta['size']):>10} {meta['added_at']:<20} {meta['name']}{note}")
    return 0


# extract 命令：先校验密文完整性，再导出解密后的明文文件。
def cmd_extract(args: argparse.Namespace) -> int:
    target = extract_file(args.vault, _read_password(args), args.selector, output=args.out, force=args.force)
    print(f"extracted to: {target}")
    return 0


# delete 命令：从文件库中移除指定文件记录，并更新索引和审计链。
def cmd_delete(args: argparse.Namespace) -> int:
    file_id = delete_file(args.vault, _read_password(args), args.selector)
    print(f"deleted from vault: {file_id}")
    return 0


# verify 命令：检查索引、审计链和所有未删除密文文件是否一致。
def cmd_verify(args: argparse.Namespace) -> int:
    ok, issues = verify_vault(args.vault, _read_password(args))
    if ok:
        print("verify ok: index, audit chain and encrypted files are consistent")
        return 0
    print("verify failed:")
    for issue in issues:
        print(f"- {issue}")
    return 2


# 性能测试，测量不同文件大小的加密和解密时间，以及对应的吞吐率。
def cmd_benchmark(args: argparse.Namespace) -> int:
    password = _read_password(args)

    # 解析测试文件大小。
    sizes = [_parse_size(item) for item in args.sizes.split(",")]
    print(f"KDF iterations: {args.iterations}")
    print(f"{'SIZE':>10} {'ENC(s)':>10} {'DEC(s)':>10} {'ENC MB/s':>10} {'DEC MB/s':>10}")
    print("-" * 58)

    # 创建临时测试目录。
    root = Path.cwd() / f".benchmark_tmp_{time.time_ns()}"
    root.mkdir()
    try:
        vault_dir = root / "vault"
        init_vault(vault_dir, password, iterations=args.iterations)

        # 对每个文件大小进行测试。
        for index, size in enumerate(sizes, start=1):
            source = root / f"plain_{index}_{size}.bin"
            source.write_bytes(os.urandom(size))

            t0 = time.perf_counter()
            result = add_file(vault_dir, password, source)
            t1 = time.perf_counter()

            out_dir = root / "out"
            out_dir.mkdir(exist_ok=True)
            t2 = time.perf_counter()
            extract_file(vault_dir, password, result["record"]["file_id"], output=out_dir, force=True)
            t3 = time.perf_counter()

            enc_time = t1 - t0
            dec_time = t3 - t2

            # 计算吞吐率。
            mb = max(size / (1024 * 1024), 1e-9)
            enc_speed = mb / enc_time if enc_time > 0 else 0.0
            dec_speed = mb / dec_time if dec_time > 0 else 0.0
            print(f"{_format_size(size):>10} {enc_time:10.4f} {dec_time:10.4f} {enc_speed:10.2f} {dec_speed:10.2f}")
    finally:
        shutil.rmtree(root, ignore_errors=True)
    return 0


# 构造命令行参数解析器，并把每个子命令绑定到对应处理函数。
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="smvault",
        description="SM4/SM3 coursework encrypted file vault",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="initialize a new vault")
    p_init.add_argument("vault", help="vault directory")
    p_init.add_argument("--iterations", type=int, default=DEFAULT_KDF_ITERATIONS)
    p_init.add_argument("--force", action="store_true", help="overwrite vault.json if it already exists")
    _add_common_password_arg(p_init)
    p_init.set_defaults(func=cmd_init)

    p_add = sub.add_parser("add", help="encrypt and add a file")
    p_add.add_argument("vault")
    p_add.add_argument("source")
    p_add.add_argument("--note", default="")
    _add_common_password_arg(p_add)
    p_add.set_defaults(func=cmd_add)

    p_list = sub.add_parser("list", help="list encrypted files")
    p_list.add_argument("vault")
    _add_common_password_arg(p_list)
    p_list.set_defaults(func=cmd_list)

    p_extract = sub.add_parser("extract", help="decrypt one file from the vault")
    p_extract.add_argument("vault")
    p_extract.add_argument("selector", help="file id prefix or original file name")
    p_extract.add_argument("--out", help="output file or existing output directory")
    p_extract.add_argument("--force", action="store_true")
    _add_common_password_arg(p_extract)
    p_extract.set_defaults(func=cmd_extract)

    p_delete = sub.add_parser("delete", help="remove one file from the vault")
    p_delete.add_argument("vault")
    p_delete.add_argument("selector", help="file id prefix or original file name")
    _add_common_password_arg(p_delete)
    p_delete.set_defaults(func=cmd_delete)

    p_verify = sub.add_parser("verify", help="check vault integrity")
    p_verify.add_argument("vault")
    _add_common_password_arg(p_verify)
    p_verify.set_defaults(func=cmd_verify)

    p_bench = sub.add_parser("benchmark", help="test add/extract performance")
    p_bench.add_argument("--sizes", default="1K,100K,1M,5M", help="comma-separated sizes, e.g. 1K,1M,10M")
    p_bench.add_argument("--iterations", type=int, default=DEFAULT_KDF_ITERATIONS)
    _add_common_password_arg(p_bench)
    p_bench.set_defaults(func=cmd_benchmark)

    return parser


# 程序入口：解析参数、执行命令，并把可预期错误转成友好的终端提示。
def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except VaultError as exc:
        print(f"error: {exc}")
        return 1
