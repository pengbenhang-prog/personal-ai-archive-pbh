import base64
import hashlib
from pathlib import Path

EXPECTED_SHA = "01AD3DA1FBB6CCEFC75BB0FAE4594E23D25B8FE0DDB1811FCC0259D902B3E61E"
EXPECTED_B64_CHARS = 88032
EXPECTED_BYTES = 66024
PARTS = [f"iphone_album_code_lite.vlt.b64.part{i}" for i in range(1, 7)]

here = Path(__file__).resolve().parent
chunks = []
for name in PARTS:
    path = here / name
    if not path.exists():
        raise SystemExit(f"缺少 {name}，请把 6 段文件放在本脚本同一目录。")
    chunks.append("".join(path.read_text(encoding="ascii").split()))

b64 = "".join(chunks)
raw = base64.b64decode(b64)
out = here / "iphone_album_code_lite.vlt"
out.write_bytes(raw)
sha = hashlib.sha256(raw).hexdigest().upper()

print(f"Base64 字符: {len(b64)}")
print(f"容器字节: {len(raw)}")
print(f"SHA-256: {sha}")

if len(b64) != EXPECTED_B64_CHARS or len(raw) != EXPECTED_BYTES or sha != EXPECTED_SHA:
    raise SystemExit("校验失败：拼接结果与预期不一致。")

print("校验通过：iphone_album_code_lite.vlt 已还原。")
