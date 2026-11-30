# -*- coding: utf-8 -*-
"""
PBAVault v2 —— 三层级联加密 + Argon2id + 门限分片

与 v1 的区别（都是实质增强，不是数字好看）：
  1) 三层级联，三把互不相同的子密钥（HKDF 从同一主密钥派生）：
       Camellia-256-CBC + HMAC-SHA256   →   ChaCha20-Poly1305   →   AES-256-GCM
     任何一层的算法将来被攻破，其余两层仍然守得住。这是 VeraCrypt 级联的思路。
  2) KDF 换成 Argon2id（内存硬），比 scrypt 抗 GPU/ASIC 更强；参数可调。
  3) 密钥承诺（key commitment）：先验证"这是不是正确那把钥匙"，再解密，避免预言机类攻击。
  4) 长度填充：明文补齐到 64 KiB 整数块，外人看不出真实大小。
  5) 头部整块参与认证：改头部任意字节即失败。

用法：
  python vault.py keygen --out master.key
  python vault.py encrypt --dir 档案目录 --out 档案.vlt --keyfile master.key
  python vault.py decrypt --in 档案.vlt --outdir 还原目录 --keyfile master.key
  python vault.py info --in 档案.vlt
  python vault.py split --keyfile master.key --n 5 --t 3 --outdir 密钥分片
  python vault.py combine --shares 分片1 分片2 分片3 --out master.key
  python vault.py --selftest
"""

import os
import sys
import io
import json
import hmac
import base64
import hashlib
import secrets
import argparse
import zipfile
import datetime

from cryptography.hazmat.primitives import hashes, padding as sym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

try:  # Camellia 在新版本里被移到 decrepit 命名空间
    from cryptography.hazmat.decrepit.ciphers.algorithms import Camellia as _Camellia
except Exception:                                    # pragma: no cover
    from cryptography.hazmat.primitives.ciphers.algorithms import Camellia as _Camellia

try:
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
    _HAS_ARGON = True
except Exception:                                    # pragma: no cover
    _HAS_ARGON = False

MAGIC = b"PBAV2\x00"
BLOCK = 64 * 1024                       # 填充块大小
ARGON_TIME = 3
ARGON_MEM = 65536                       # KiB = 64 MiB
ARGON_LANES = 4
KEY_LEN = 32

LAYERS = ["Camellia-256-CBC+HMAC-SHA256", "ChaCha20-Poly1305", "AES-256-GCM"]


# ------------------------------------------------------------- 基础工具

def b64e(b):
    return base64.b64encode(b).decode("ascii")


def b64d(s):
    return base64.b64decode(s.encode("ascii"))


def now():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


# ------------------------------------------------------------- 主密钥派生

def derive_master(passphrase, keyfile_bytes, salt):
    """口令 + 密钥文件（任一或两者）→ 32 字节主密钥。"""
    if not passphrase and keyfile_bytes is None:
        raise SystemExit("必须提供 --pass 或 --keyfile 至少一种")
    if _HAS_ARGON:
        raw = Argon2id(salt=salt, length=KEY_LEN, iterations=ARGON_TIME,
                       lanes=ARGON_LANES, memory_cost=ARGON_MEM).derive(
            (passphrase or "").encode("utf-8"))
    else:
        from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
        raw = Scrypt(salt=salt, length=KEY_LEN, n=2 ** 15, r=8, p=1).derive(
            (passphrase or "").encode("utf-8"))
    if keyfile_bytes is not None:
        hf = hashlib.sha256(b"kf" + keyfile_bytes + salt).digest()
        raw = bytes(a ^ b for a, b in zip(raw, hf))
    return raw


def subkeys(master, salt):
    """从主密钥派生三把加密子密钥 + 一把 MAC 密钥 + 一把承诺密钥。"""
    out = {}
    for label, n in (("camellia", 32), ("chacha", 32), ("aesgcm", 32),
                     ("hmac", 32), ("commit", 32), ("iv", 16), ("nonce_c", 12), ("nonce_a", 12)):
        k = HKDF(algorithm=hashes.SHA256(), length=n, salt=salt,
                 info=("pbavault/v2/" + label).encode()).derive(master)
        out[label] = k
    return out


def key_commit(master):
    return hashlib.sha256(b"pbavault-commit-v2" + master).digest()


# ------------------------------------------------------------- 三层编解码

def _pkcs7(data, block=16):
    p = sym_padding.PKCS7(block * 8).padder()
    return p.update(data) + p.finalize()


def _unpkcs7(data, block=16):
    u = sym_padding.PKCS7(block * 8).unpadder()
    return u.update(data) + u.finalize()


def camellia_encrypt(data, key, mac_key):
    iv = secrets.token_bytes(16)
    c = Cipher(_Camellia(key), modes.CBC(iv)).encryptor()
    ct = c.update(_pkcs7(data)) + c.finalize()
    tag = hmac.new(mac_key, iv + ct, hashlib.sha256).digest()
    return iv + ct + tag


def camellia_decrypt(blob, key, mac_key):
    if len(blob) < 16 + 16 + 32:
        raise ValueError("层 1 数据过短")
    iv, ct, tag = blob[:16], blob[16:-32], blob[-32:]
    if not hmac.compare_digest(tag, hmac.new(mac_key, iv + ct, hashlib.sha256).digest()):
        raise ValueError("层 1 认证失败")
    d = Cipher(_Camellia(key), modes.CBC(iv)).decryptor()
    return _unpkcs7(d.update(ct) + d.finalize())


def chacha_encrypt(data, key, nonce):
    return ChaCha20Poly1305(key).encrypt(nonce, data, b"pbavault-layer2")


def chacha_decrypt(blob, key, nonce):
    return ChaCha20Poly1305(key).decrypt(nonce, blob, b"pbavault-layer2")


def aes_encrypt(data, key, nonce, aad):
    return AESGCM(key).encrypt(nonce, data, aad)


def aes_decrypt(blob, key, nonce, aad):
    return AESGCM(key).decrypt(nonce, blob, aad)


# ------------------------------------------------------------- 容器

def pack_dir(path):
    """打包成内存 zip；文件名、目录结构都会进密文。"""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for root, _d, files in os.walk(path):
            for f in files:
                full = os.path.join(root, f)
                rel = os.path.relpath(full, path)
                z.write(full, rel)
    return buf.getvalue()


def _pad(payload):
    """在 payload 前放一段明元信息（真实长度），整体补到 64 KiB 整数块。"""
    inner = json.dumps({"len": len(payload)}, ensure_ascii=False).encode("utf-8")
    head = inner + b"\n"
    total = len(head) + len(payload)
    target = (total + BLOCK - 1) // BLOCK * BLOCK
    if target == total:
        target += BLOCK
    return head + payload + secrets.token_bytes(target - total)


def _unpad(blob):
    idx = blob.find(b"\n")
    if idx < 0 or idx > 4096:
        raise ValueError("内层头部损坏")
    meta = json.loads(blob[:idx].decode("utf-8"))
    n = int(meta["len"])
    return blob[idx + 1: idx + 1 + n]


def encrypt_bytes(data, passphrase, keyfile_bytes, hint=""):
    salt = secrets.token_bytes(16)
    master = derive_master(passphrase, keyfile_bytes, salt)
    sk = subkeys(master, salt)

    payload = _pad(data)

    l1 = camellia_encrypt(payload, sk["camellia"], sk["hmac"])
    l2 = chacha_encrypt(l1, sk["chacha"], sk["nonce_c"])

    header = {
        "v": 2,
        "layers": LAYERS,
        "kdf": {
            "name": "argon2id" if _HAS_ARGON else "scrypt",
            "argon2": {"t": ARGON_TIME, "m": ARGON_MEM, "p": ARGON_LANES} if _HAS_ARGON else
                      {"n": 2 ** 15, "r": 8, "p": 1},
            "salt": b64e(salt),
            "keyfile": keyfile_bytes is not None,
            "passphrase": bool(passphrase),
        },
        "kc": b64e(key_commit(master)),
        "nonce_a": b64e(sk["nonce_a"]),
        "pad_block": BLOCK,
        "created": now(),
        "hint": hint,
    }
    hb = json.dumps(header, ensure_ascii=False).encode("utf-8")
    l3 = aes_encrypt(l2, sk["aesgcm"], sk["nonce_a"], MAGIC + hb)
    return MAGIC + len(hb).to_bytes(4, "big") + hb + l3


def parse_container(blob):
    if not blob.startswith(MAGIC):
        raise SystemExit("不是 PBAVault v2 容器（或被截断）")
    try:
        hl = int.from_bytes(blob[len(MAGIC):len(MAGIC) + 4], "big")
        start = len(MAGIC) + 4
        hb = blob[start:start + hl]
        header = json.loads(hb.decode("utf-8"))
    except Exception:
        raise SystemExit("文件头损坏或被改动过，拒绝解析")
    return header, hb, blob[start + hl:]


def decrypt_bytes(blob, passphrase, keyfile_bytes):
    header, hb, ct = parse_container(blob)
    salt = b64d(header["kdf"]["salt"])
    master = derive_master(passphrase, keyfile_bytes, salt)
    if not hmac.compare_digest(b64d(header["kc"]), key_commit(master)):
        raise SystemExit("密钥不对（密钥承诺校验未通过）")
    sk = subkeys(master, salt)
    try:
        l2 = aes_decrypt(ct, sk["aesgcm"], b64d(header["nonce_a"]), MAGIC + hb)
    except Exception:
        raise SystemExit("解密失败：第 3 层认证未通过（密文被改动过）")
    try:
        l1 = chacha_decrypt(l2, sk["chacha"], sk["nonce_c"])
    except Exception:
        raise SystemExit("解密失败：第 2 层认证未通过")
    try:
        payload = camellia_decrypt(l1, sk["camellia"], sk["hmac"])
        return _unpad(payload)
    except Exception:
        raise SystemExit("解密失败：第 1 层认证未通过")


# ------------------------------------------------------------- Shamir 门限

_EXP = [0] * 512
_LOG = [0] * 256


def _init_gf():
    x = 1
    for i in range(255):
        _EXP[i] = x
        _LOG[x] = i
        x <<= 1
        if x & 0x100:
            x ^= 0x11D
    for i in range(255, 512):
        _EXP[i] = _EXP[i - 255]


_init_gf()


def _mul(a, b):
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def _div(a, b):
    if b == 0:
        raise SystemExit("分片数据非法")
    if a == 0:
        return 0
    return _EXP[(_LOG[a] - _LOG[b]) % 255]


def split_secret(secret, t, n):
    if not (2 <= t <= n <= 255):
        raise SystemExit("参数需满足 2 <= t <= n <= 255")
    shares = [[0] * len(secret) for _ in range(n)]
    for b in range(len(secret)):
        coeffs = [secret[b]] + [secrets.randbelow(256) for _ in range(t - 1)]
        for i in range(n):
            x = i + 1
            y = 0
            for c in reversed(coeffs):
                y = _mul(y, x) ^ c
            shares[i][b] = y
    return [(i + 1, bytes(shares[i])) for i in range(n)]


def combine_shares(shares):
    xs = [s[0] for s in shares]
    k = len(shares)
    out = bytearray(len(shares[0][1]))
    for b in range(len(out)):
        v = 0
        for i in range(k):
            num = den = 1
            for j in range(k):
                if i == j:
                    continue
                num = _mul(num, xs[j])
                den = _mul(den, xs[j] ^ xs[i])
            v ^= _mul(shares[i][1][b], _div(num, den))
        out[b] = v
    return bytes(out)


SHARE_MAGIC = "PBAV-SHARE"
SHARE_VER = "v2"


def share_text(x, y, t, n):
    return "%s %s t=%d n=%d x=%d y=%s\n" % (SHARE_MAGIC, SHARE_VER, t, n, x, b64e(y))


def parse_share(text):
    parts = text.strip().splitlines()[0].split()
    if parts[0] != SHARE_MAGIC:
        raise SystemExit("不是分片文件")
    d = dict(p.split("=", 1) for p in parts[2:])
    return int(d["x"]), b64d(d["y"]), int(d["t"]), int(d["n"])


# ------------------------------------------------------------- 命令

def cmd_keygen(a):
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    groups = ["".join(secrets.choice(alphabet) for _ in range(8)) for _ in range(8)]
    text = "-".join(groups)
    with open(a.out, "w", encoding="utf-8", newline="\n") as f:
        f.write(text + "\n")
    print("已生成主密钥：%s" % a.out)
    print(text)
    print("长度 %d 字符，熵约 %d bit" % (len(text), 48 * 8))


def _load_key(a):
    p = getattr(a, "passphrase", None)
    kf = None
    if getattr(a, "keyfile", None):
        with open(a.keyfile, "rb") as f:
            kf = f.read()
        try:
            kf = kf.decode("utf-8").strip().encode("utf-8")
        except Exception:
            pass
    return p, kf


def cmd_encrypt(a):
    if a.dir and a.file:
        raise SystemExit("--dir 与 --file 只能二选一")
    if a.dir:
        data, src = pack_dir(a.dir), a.dir
    elif a.file:
        with open(a.file, "rb") as f:
            data = f.read()
        src = a.file
    else:
        raise SystemExit("需要 --dir 或 --file")
    p, kf = _load_key(a)
    blob = encrypt_bytes(data, p, kf, a.hint or "")
    with open(a.out, "wb") as f:
        f.write(blob)
    print("已加密：%s -> %s" % (src, a.out))
    print("明文 %d 字节 → 密文 %d 字节" % (len(data), len(blob)))
    print("容器可公开：三层认证加密，头部与正文都被认证。")


def cmd_decrypt(a):
    with open(a.inp, "rb") as f:
        blob = f.read()
    p, kf = _load_key(a)
    data = decrypt_bytes(blob, p, kf)
    if a.outfile:
        with open(a.outfile, "wb") as f:
            f.write(data)
        print("已还原文件：%s（%d 字节）" % (a.outfile, len(data)))
        return
    if not a.outdir:
        raise SystemExit("需要 --outdir 或 --outfile")
    os.makedirs(a.outdir, exist_ok=True)
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        names = z.namelist()
        z.extractall(a.outdir)
    print("已还原 %d 个文件到：%s" % (len(names), a.outdir))


def cmd_info(a):
    with open(a.inp, "rb") as f:
        blob = f.read()
    header, _hb, ct = parse_container(blob)
    print("版本：v%s" % header["v"])
    print("层序：%s" % " → ".join(header["layers"]))
    print("KDF：%s %s" % (header["kdf"]["name"], json.dumps(header["kdf"]["argon2"])))
    print("需要密钥文件：%s ｜ 需要口令：%s" % (header["kdf"]["keyfile"], header["kdf"]["passphrase"]))
    print("填充块：%d 字节" % header["pad_block"])
    print("创建时间：%s" % header["created"])
    print("提示：%s" % (header["hint"] or "（无）"))
    print("密文长度：%d 字节" % len(ct))


def cmd_split(a):
    p, kf = _load_key(a)
    if p or kf is None:
        raise SystemExit("split 只接受 --keyfile")
    shares = split_secret(kf, a.t, a.n)
    os.makedirs(a.outdir, exist_ok=True)
    for x, y in shares:
        with open(os.path.join(a.outdir, "share_%03d.share" % x), "w",
                  encoding="utf-8", newline="\n") as f:
            f.write(share_text(x, y, a.t, a.n))
    print("已拆成 %d 份，门限 t=%d → %s" % (a.n, a.t, a.outdir))
    print("「必须全齐」模式丢一份即永久丢失" if a.t == a.n else "任意 %d 份即可还原" % a.t)


def cmd_combine(a):
    xs = []
    for p in a.shares:
        with open(p, encoding="utf-8") as f:
            xs.append(parse_share(f.read()))
    t = xs[0][2]
    if len(xs) < t:
        raise SystemExit("分片不够：需要 %d 份，只给了 %d 份" % (t, len(xs)))
    secret = combine_shares([(x, y) for x, y, _t, _n in xs[:t]])
    with open(a.out, "w", encoding="utf-8", newline="\n") as f:
        f.write(secret.decode("utf-8", "ignore").strip() + "\n")
    print("已还原主密钥：%s（用了 %d 份）" % (a.out, min(len(xs), t)))


def verify():
    kf = b"selftest-key-material"
    blob = encrypt_bytes(b"hello pbavault", None, kf, "selftest")
    assert decrypt_bytes(blob, None, kf) == b"hello pbavault", "正常解密失败"

    bad = bytearray(blob)
    bad[8] ^= 1
    try:
        decrypt_bytes(bytes(bad), None, kf)
        raise SystemExit("自检失败：头部篡改未被发现")
    except SystemExit as e:
        if "自检失败" in str(e):
            raise

    bad2 = bytearray(blob)
    bad2[-1] ^= 1
    try:
        decrypt_bytes(bytes(bad2), None, kf)
        raise SystemExit("自检失败：正文篡改未被发现")
    except SystemExit as e:
        if "自检失败" in str(e):
            raise

    try:
        decrypt_bytes(blob, None, b"wrong-key")
        raise SystemExit("自检失败：错误密钥未被拒绝")
    except SystemExit as e:
        if "自检失败" in str(e):
            raise

    print("自检通过：正常解密 ✅ ｜ 篡改头部被拒 ✅ ｜ 篡改正文被拒 ✅ ｜ 错误密钥被拒 ✅")
    print("KDF：%s ｜ 层序：%s" % ("Argon2id" if _HAS_ARGON else "scrypt", " → ".join(LAYERS)))


def main():
    ap = argparse.ArgumentParser(prog="vault", description="PBAVault v2 档案加密")
    ap.add_argument("--selftest", action="store_true")
    sub = ap.add_subparsers(dest="cmd", required=False)

    k = sub.add_parser("keygen"); k.add_argument("--out", default="master.key"); k.set_defaults(func=cmd_keygen)

    e = sub.add_parser("encrypt")
    e.add_argument("--dir"); e.add_argument("--file"); e.add_argument("--out", required=True)
    e.add_argument("--keyfile"); e.add_argument("--pass", dest="passphrase"); e.add_argument("--hint", default="")
    e.set_defaults(func=cmd_encrypt)

    d = sub.add_parser("decrypt")
    d.add_argument("--in", dest="inp", required=True); d.add_argument("--outdir"); d.add_argument("--outfile")
    d.add_argument("--keyfile"); d.add_argument("--pass", dest="passphrase")
    d.set_defaults(func=cmd_decrypt)

    i = sub.add_parser("info"); i.add_argument("--in", dest="inp", required=True); i.set_defaults(func=cmd_info)

    s = sub.add_parser("split")
    s.add_argument("--keyfile", required=True); s.add_argument("--n", type=int, default=5)
    s.add_argument("--t", type=int, default=3); s.add_argument("--outdir", default="shares")
    s.set_defaults(func=cmd_split)

    c = sub.add_parser("combine")
    c.add_argument("--shares", nargs="+", required=True); c.add_argument("--out", default="master.recovered.key")
    c.set_defaults(func=cmd_combine)

    args = ap.parse_args()
    if getattr(args, "selftest", False):
        verify(); return
    if not getattr(args, "cmd", None):
        ap.print_help(); return
    args.func(args)


if __name__ == "__main__":
    main()
