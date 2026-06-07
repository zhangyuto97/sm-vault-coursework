# 基于 SM4/SM3 的轻量级保密文件库

这是本人《密码学导论》课程大作业的代码部分。本项目用 Python 实现了一个简单的本地保密文件库，可以把文件加密放入文件库，再通过口令查看、导出和校验。

本项目没有直接调用密码算法库，SM3、HMAC-SM3、PBKDF2-HMAC-SM3、SM4 和 SM4-CTR 都放在 `src/smvault` 目录下。

## 主要功能

- 初始化文件库
- 添加文件
- 查看文件列表
- 导出文件
- 删除文件
- 校验文件库是否被篡改
- 简单测试加解密效率

## 目录说明

```text
sm-vault-coursework/
  main.py                  # 命令行入口
  src/smvault/             # 主要代码
  tests/                   # 单元测试
  examples/                # 示例文件
  scripts/run_demo.py      # 一键演示脚本
```

## 快速运行

建议先进入项目目录：

```bash
cd sm-vault-coursework
```

初始化文件库：

```bash
python main.py init demo_vault
```

添加示例文件：

```bash
python main.py add demo_vault examples/sample_notes.txt --note "demo file"
```

查看文件列表：

```bash
python main.py list demo_vault
```

校验完整性：

```bash
python main.py verify demo_vault
```

导出文件：

```bash
python main.py extract demo_vault sample_notes.txt --out out
```

运行这些命令时会提示输入 `Vault password:`，输入时不会显示字符，这是正常的。


## 性能测试

```bash
python main.py benchmark --sizes 1K,10K,100K --iterations 100
```

输出内容包括加密时间、解密时间和吞吐率。

## 单元测试

```bash
python -m unittest discover -s tests
```

测试内容包括 SM3/SM4 测试向量、文件库基本流程、错误口令和密文篡改检测。

## 简单设计说明

用户只需要记住一个主口令。程序不会保存明文口令，而是用随机盐和 PBKDF2-HMAC-SM3 派生根密钥。

每个文件会再派生三类子密钥：

- `enc_key`：加密文件内容
- `meta_key`：加密文件名、路径和备注
- `mac_key`：校验密文和文件记录

文件内容使用 SM4-CTR 加密，完整性校验使用 HMAC-SM3。这样即使密文文件被手动修改，`verify` 命令也能检测出来。

## 课程报告

报告 PDF 放在 `report/作品报告_张语瞳_PB24051055.pdf`。
