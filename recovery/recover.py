#!/usr/bin/env python3
"""SecretVault v2 跨平台独立最小还原脚本（仅依赖标准库 + argon2-cffi + cryptography）。"""

from __future__ import annotations

import argparse
import base64
import datetime
import getpass
import json
import sys
from pathlib import Path

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def b64d(value: str) -> bytes:
    return base64.b64decode(value, validate=True)


def decrypt_aes_gcm(key: bytes, blob: dict, aad: bytes) -> bytes:
    nonce = b64d(blob["nonce"])
    ciphertext = b64d(blob["ciphertext"])
    tag = b64d(blob["tag"])
    return AESGCM(key).decrypt(nonce, ciphertext + tag, aad)


def decrypt_vault_v2(doc: dict, passphrase: str) -> dict:
    version = doc.get("version")
    if version != 2:
        raise ValueError(f"recover.py 仅支持 SecretVault v2 格式（当前文件版本：{version}）。")

    kdf = doc["kdf"]
    if str(kdf.get("algorithm", "")).lower() != "argon2id":
        raise ValueError(f"不支持的 KDF 算法：{kdf.get('algorithm')}")

    kek = hash_secret_raw(
        secret=passphrase.encode("utf-8"),
        salt=b64d(kdf["salt"]),
        time_cost=int(kdf["iterations"]),
        memory_cost=int(kdf["memoryKb"]),
        parallelism=int(kdf["parallelism"]),
        hash_len=32,
        type=Type.ID,
    )

    vmk = decrypt_aes_gcm(kek, doc["encryptedMasterKey"], b"SecretVault:VaultMasterKey:v2")
    if len(vmk) != 32:
        raise ValueError("解密后的库级主密钥长度异常。")

    exported_groups = []
    for group in doc["groups"]:
        group_id = group["id"]
        exported_items = []
        for item in group["items"]:
            item_id = item["id"]
            crypto = item["crypto"]
            aad = f"SecretVault:Item:v2:{group_id}:{item_id}".encode("utf-8")
            dek = HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=b64d(crypto["salt"]),
                info=aad,
            ).derive(vmk)
            plaintext = decrypt_aes_gcm(dek, crypto, aad)
            payload = json.loads(plaintext.decode("utf-8"))
            entry = {
                "id": item_id,
                "updatedAt": item.get("updatedAt"),
                "label": payload.get("label", ""),
                "kind": payload.get("kind", "Single"),
            }
            for key_name in ("value", "values", "fields", "note"):
                if payload.get(key_name) is not None:
                    entry[key_name] = payload[key_name]
            exported_items.append(entry)

        exported_groups.append({
            "id": group_id,
            "title": group.get("title", ""),
            "updatedAt": group.get("updatedAt"),
            "items": exported_items,
        })

    return {
        "exportedAt": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "sourceVersion": 2,
        "groups": exported_groups,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="SecretVault v2 独立解密还原脚本")
    parser.add_argument("-i", "--input", help="加密库文件路径（vault.json）")
    parser.add_argument("-o", "--output", help="输出明文 JSON 路径（省略则打印到标准输出）")
    args = parser.parse_args()

    input_path = args.input or input("请输入 vault.json 路径: ").strip().strip('"').strip("'")
    path = Path(input_path)
    if not path.is_file():
        print(f"错误：找不到文件 {path}", file=sys.stderr)
        return 1

    passphrase = sys.stdin.readline().lstrip("\ufeff").rstrip("\r\n") if not sys.stdin.isatty() else getpass.getpass("请输入主口令: ")
    if not passphrase:
        print("错误：主口令不能为空。", file=sys.stderr)
        return 1

    doc = json.loads(path.read_text(encoding="utf-8"))
    result = decrypt_vault_v2(doc, passphrase)
    text = json.dumps(result, ensure_ascii=False, indent=2)

    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
        print(f"还原成功，已写入：{args.output}", file=sys.stderr)
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
