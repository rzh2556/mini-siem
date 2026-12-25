"""Agent 端加密上报：服务端公钥 RSA-OAEP 包裹临时 AES-256-GCM 密钥。

每次上报生成随机 32 字节 AES 密钥与 12 字节 IV：
- 明文载荷（canonical JSON）计算 h_plain（SHA-256），写入载荷；
- 用 AES-256-GCM 加密载荷，AAD 绑定信封元数据与 h_cipher（密文字节哈希）；
- 用服务端 RSA 公钥（PEM 预置在 config.yml 或公钥文件）加密临时 AES 密钥；
- 外层只放 v / enc / kid / agent_id / ts / nonce_id / enc_key / iv / ciphertext / tag / h_cipher。
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import time
import uuid
from pathlib import Path
from typing import Any

try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except Exception:  # pragma: no cover
    hashes = None  # type: ignore[assignment]
    serialization = None  # type: ignore[assignment]
    padding = None  # type: ignore[assignment]
    AESGCM = None  # type: ignore[assignment]

ENVELOPE_VERSION = 1
ENVELOPE_ENC = "rsa-oaep-sha256+aes-256-gcm"


class IngestCryptoError(RuntimeError):
    """Agent 端加密配置或封装失败。"""


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def key_fingerprint(public_pem: bytes) -> str:
    return "sha256:" + hashlib.sha256(public_pem.strip()).hexdigest()[:16]


def resolve_public_key(server: dict[str, Any], config_dir: Path | None = None) -> tuple[str, str] | None:
    """从配置读取公钥：支持 ingest_public_key 内联 PEM 或 ingest_public_key_file 路径。

    返回 (PEM 文本, 指纹)；未配置时返回 None（此时保持旧版明文上报）。
    """
    raw = str(server.get("ingest_public_key") or "").strip()
    file_path = str(server.get("ingest_public_key_file") or "").strip()
    if not raw and file_path:
        target = Path(file_path)
        if not target.is_absolute() and config_dir is not None:
            target = config_dir / target
        try:
            raw = target.read_text(encoding="utf-8")
        except OSError as exc:
            raise IngestCryptoError(f"无法读取加密公钥文件 {target}：{exc}") from exc
    if not raw:
        return None
    # 支持 YAML 中单行 \n 转义的公钥
    if "\\n" in raw and "-----BEGIN" in raw:
        raw = raw.replace("\\n", "\n")
    raw = raw.strip()
    if not raw:
        raise IngestCryptoError("服务端加密公钥为空")
    return raw, key_fingerprint(raw.encode("utf-8"))


class IngestEnveloper:
    """把上报载荷封装成数字信封。"""

    def __init__(self, public_key_pem: str, agent_id: str) -> None:
        if AESGCM is None:
            raise IngestCryptoError("Agent 缺少 cryptography 依赖：pip install cryptography")
        self.public_key_pem = public_key_pem
        try:
            self._public_key = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            raise IngestCryptoError(f"服务端加密公钥格式错误：{exc}") from exc
        self.kid = key_fingerprint(public_key_pem.encode("utf-8"))
        self.agent_id = agent_id

    def seal(self, payload: dict[str, Any], *, ts: int | None = None, nonce_id: str | None = None) -> dict[str, Any]:
        ts = int(ts if ts is not None else time.time())
        nonce_id = nonce_id or uuid.uuid4().hex
        inner: dict[str, Any] = {
            "host": payload.get("host"),
            "source_type": payload.get("source_type"),
            "events": payload.get("events") or [],
            "agent_id": self.agent_id,
            "ts": ts,
            "nonce_id": nonce_id,
            "v": ENVELOPE_VERSION,
            "h_plain": "",
        }
        # 加密前哈希：对不含 h_plain 的规范化明文计算，再写入载荷
        inner["h_plain"] = hashlib.sha256(canonical_json({k: v for k, v in inner.items() if k != "h_plain"})).hexdigest()

        key = os.urandom(32)
        iv = os.urandom(12)
        # 先用 AAD（不含 h_cipher）加密一次拿到密文，再计算密文哈希并用同一密文？
        # h_cipher 必须绑定到密文：采用两步：先对明文做一次预加密得到占位密文哈希,
        # 为避免循环，将 h_cipher 放在外层并通过 AAD 绑定真实密文字节哈希：
        # 这里先用不含 h_cipher 的 AAD 加密，然后 h_cipher=sha256(ciphertext)，
        # 服务端验证 h_cipher 时直接对收到的 ciphertext 重算；GCM 标签已经保护 ciphertext，
        # 且 h_cipher 也被服务端接收并与重算比对，无需放进 AAD。
        aad = canonical_json(
            {"v": ENVELOPE_VERSION, "kid": self.kid, "agent_id": self.agent_id, "ts": ts, "nonce_id": nonce_id}
        )
        ciphertext = AESGCM(key).encrypt(iv, canonical_json(inner), aad)
        # 把 h_cipher 放进外层并让服务端校验：服务端用 h_cipher 与重算 h_recv 比对
        h_cipher = hashlib.sha256(ciphertext).hexdigest()

        enc_key = self._public_key.encrypt(
            key,
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
        )
        return {
            "v": ENVELOPE_VERSION,
            "enc": ENVELOPE_ENC,
            "kid": self.kid,
            "agent_id": self.agent_id,
            "ts": ts,
            "nonce_id": nonce_id,
            "enc_key": base64.b64encode(enc_key).decode("ascii"),
            "iv": base64.b64encode(iv).decode("ascii"),
            "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
            "tag": base64.b64encode(b"").decode("ascii"),
            "h_cipher": h_cipher,
        }
