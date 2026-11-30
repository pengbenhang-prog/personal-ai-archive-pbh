# 相册代码加密包 · GitHub 轻量版（2026-11-30）

本目录只有密文、文本装甲和解密工具，**没有原图、没有密钥、没有明文缩略图**。

## 文件

| 文件 | 作用 |
|---|---|
| `iphone_album_code_lite.vlt.b64.part1` ~ `part6` | 密文的 Base64 文本装甲，按顺序拼接后还原 `.vlt` |
| `vault_v2.py` | PBAVault v2 解密工具，与本地加密工具同版 |
| `verify_parts.py` | 一键拼接 6 段、还原 `.vlt` 并校验 SHA-256 |
| `README.md` | 本说明 |

## 容器参数

| 项目 | 值 |
|---|---|
| 容器 | `iphone_album_code_lite.vlt` |
| 大小 | 66,024 字节 |
| SHA-256 | `01AD3DA1FBB6CCEFC75BB0FAE4594E23D25B8FE0DDB1811FCC0259D902B3E61E` |
| 明文 | 6 张照片（长边 320 px，JPEG q55）+ `manifest.json` + `decode_photos.py` + 包内 `README.md` |
| 加密层 | Camellia-256-CBC+HMAC-SHA256 → ChaCha20-Poly1305 → AES-256-GCM |
| KDF | Argon2id |
| 主密钥指纹 | `0BF3F5FD22021CFB`（只是指纹，不是密钥） |

## 怎么还原

需要 Python 3 和 `cryptography`：

```powershell
pip install cryptography
```

6 段合计 88,032 个 Base64 字符（`part1`~`part4` 各 11,004 字符，`part5`~`part6` 各 22,008 字符），拼接时不要插空行。

### 1. 把 6 段文本装甲拼回 `.b64`

```powershell
Get-ChildItem .\iphone_album_code_lite.vlt.b64.part* |
  Sort-Object Name |
  ForEach-Object { Get-Content -LiteralPath $_.FullName -Raw } |
  Set-Content -LiteralPath .\iphone_album_code_lite.vlt.b64 -NoNewline
```

### 2. `.b64` 解成 `.vlt`，并核对 SHA-256

```powershell
python -c "import base64; open('iphone_album_code_lite.vlt','wb').write(base64.b64decode(open('iphone_album_code_lite.vlt.b64').read()))"
Get-FileHash .\iphone_album_code_lite.vlt -Algorithm SHA256
```

哈希应为 `01AD3DA1FBB6CCEFC75BB0FAE4594E23D25B8FE0DDB1811FCC0259D902B3E61E`。

也可以直接运行 `python verify_parts.py`，它会自动完成第 1、2 步并核对哈希。

### 3. 用主密钥解密

```powershell
python vault_v2.py info --in .\iphone_album_code_lite.vlt
python vault_v2.py decrypt --in .\iphone_album_code_lite.vlt --outdir .\还原 --keyfile .\主密钥.txt
python .\还原\decode_photos.py
```

`主密钥.txt` 不在本仓库，必须由你自己离线保管；没有它解不开。

## 选的照片

1. 城市上空
2. 窗边的树
3. 公路与山
4. 田野
5. 江边日落
6. 彩色光影

只选风景、植物、光影，不含人物正脸、证件、票据、聊天截图。

## 说明

- 这是 **GitHub 轻量版**：照片长边 320 px、JPEG q55，为了能通过 GitHub 的纯文本接口上传。
- 完整 1600 px 版本仍在本地，未上传；登录 GitHub 后可用浏览器上传二进制 `.vlt` 替换。
- 公开仓库只放密文；密钥与原始照片都不在仓库里。
