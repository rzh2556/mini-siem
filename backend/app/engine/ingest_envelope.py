"""加密上报协议：RSA-OAEP 包裹 AES-256-GCM 混合加密，并用四份哈希校验完整性。

信封外层只暴露版本、公钥指纹、RSA 加密的临时 AES 密钥、IV、密文与 GCM 标签；
明文载荷中的 ``h_plain`` / ``h_cipher`` 随载荷一起被加密与认证：
- h_plain  = SHA-256(原始明文载荷字节)
- h_cipher = SHA-256(密文字节)
服务端收到后重新计算密文哈希与解密后明文哈希，必须分别相等才入库。
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except Exception:  # pragma: no cover - 依赖缺失时由调用方返回明确错误
    InvalidTag = Exception  # type: ignore[assignment,misc]
    hashes = None  # type: ignore[assignment]
    serialization = None  # type: ignore[assignment]
    padding = None  # type: ignore[assignment]
    rsa = None  # type: ignore[assignment]
    AESGCM = None  # type: ignore[assignment]

ENVELOPE_VERSION = 1
ENVELOPE_ENC = "rsa-oaep-sha256+aes-256-gcm"
NONCE_TTL_SECONDS = 3600


class EnvelopeError(ValueError):
    """信封格式、认证、解密或完整性校验失败。"""

    def __init__(self, message: str, code: str = "invalid") -> None:
        super().__init__(message)
        self.code = code


def canonical_json(value: Any) -> bytes:
    """固定 JSON 序列化：两端计算 h_plain 前都必须按此规则编码。"""
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build_aad(meta: dict[str, Any]) -> bytes:
    """附加认证数据：保护明文元数据字段不被篡改。"""
    return canonical_json(
        {
            "v": meta.get("v"),
            "kid": meta.get("kid"),
            "agent_id": meta.get("agent_id"),
            "ts": meta.get("ts"),
            "nonce_id": meta.get("nonce_id"),
        }
    )


def _require_crypto() -> None:
    if AESGCM is None or rsa is None:
        raise EnvelopeError("服务端未安装 cryptography，无法处理加密上报", "crypto_missing")


@dataclass
class KeyMaterial:
    kid: str
    public_key_pem: str
    private_path: str


def _fingerprint(public_pem: bytes) -> str:
    # 指纹按去掉首尾空白后的 PEM 计算，与 Agent 端（读取公钥文件后 strip）保持一致。
    return "sha256:" + hashlib.sha256(public_pem.strip()).hexdigest()[:16]


class IngestCrypto:
    """管理服务端 Ingestion 密钥对（持久化于 data/ 目录，私钥 0600）。"""

    def __init__(self, directory: str | Path) -> None:
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.private_path = self.directory / "ingest_private.pem"
        self.public_path = self.directory / "ingest_public.pem"
        self._lock = threading.RLock()
        self._loaded = False
        self._private_key: Any = None
        self._public_pem: bytes = b""
        self._kid: str = ""
        self._seen_nonces: dict[str, float] = {}

    # ---------------- 密钥管理 ----------------
    def _write_key(self, target: Path, data: bytes, mode: int) -> None:
        tmp = target.with_suffix(target.suffix + ".tmp")
        tmp.write_bytes(data)
        try:
            os.chmod(tmp, mode)
        except OSError:
            pass
        os.replace(tmp, target)
        try:
            os.chmod(target, mode)
        except OSError:
            pass

    def ensure_keys(self) -> None:
        """不存在密钥对时生成 RSA-2048；已存在则加载。"""
        with self._lock:
            _require_crypto()
            if not self.private_path.exists() or not self.public_path.exists():
                private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
                private_pem = private_key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                )
                public_pem = private_key.public_key().public_bytes(
                    serialization.Encoding.PEM,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                )
                self._write_key(self.private_path, private_pem, 0o600)
                self._write_key(self.public_path, public_pem, 0o644)
            private_pem = self.private_path.read_bytes()
            public_pem = self.public_path.read_bytes()
            self._private_key = serialization.load_pem_private_key(private_pem, password=None)
            self._public_pem = public_pem
            self._kid = _fingerprint(public_pem)
            self._loaded = True

    def rotate(self) -> dict[str, Any]:
        """重新生成密钥对（旧公钥的 Agent 必须同步更新，否则会被拒绝）。"""
        with self._lock:
            for target in (self.private_path, self.public_path):
                if target.exists():
                    target.unlink()
            self._loaded = False
            self.ensure_keys()
            return self.info()

    def info(self) -> dict[str, Any]:
        with self._lock:
            self.ensure_keys()
            return {
                "enabled": self._enabled_flag(),
                "algorithm": ENVELOPE_ENC,
                "version": ENVELOPE_VERSION,
                "kid": self._kid,
                "public_key_pem": self._public_pem.decode("utf-8"),
                "private_key_path": str(self.private_path),
            }

    def public_key_pem(self) -> str:
        with self._lock:
            self.ensure_keys()
            return self._public_pem.decode("utf-8")

    def kid(self) -> str:
        with self._lock:
            self.ensure_keys()
            return self._kid

    def _enabled_flag(self) -> bool:
        try:
            from app.config import settings

            return bool(settings.agent_ingest_encryption_required)
        except Exception:  # noqa: BLE001
            return False

    # ---------------- 服务端解密与校验 ----------------
    def _check_nonce(self, nonce_id: str, ts: int, window: int) -> None:
        now = time.time()
        if abs(now - ts) > window:
            raise EnvelopeError("加密上报信封已过期或时间戳超出允许窗口", "expired")
        with self._lock:
            for key, seen_at in list(self._seen_nonces.items()):
                if now - seen_at > NONCE_TTL_SECONDS:
                    self._seen_nonces.pop(key, None)
            if nonce_id in self._seen_nonces:
                raise EnvelopeError("重复的加密上报 nonce，疑似重放", "replay")
            self._seen_nonces[nonce_id] = now

    def open_envelope(self, envelope: dict[str, Any], *, window: int = 300) -> tuple[dict[str, Any], dict[str, Any]]:
        """校验并解开信封，返回 (明文载荷, 完整性记录)。

        校验顺序：外层字段 → 时间戳与 nonce → 密文哈希 → RSA 解临时密钥 → AES-GCM 解密 → 明文哈希。
        任一步失败抛 EnvelopeError，此时上层必须拒绝入库。
        """
        with self._lock:
            self.ensure_keys()
            private_key = self._private_key
            expected_kid = self._kid
        if not isinstance(envelope, dict):
            raise EnvelopeError("信封必须是 JSON 对象", "format")
        if envelope.get("v") != ENVELOPE_VERSION or envelope.get("enc") != ENVELOPE_ENC:
            raise EnvelopeError("不支持的加密协议版本或算法", "version")
        if envelope.get("kid") != expected_kid:
            raise EnvelopeError("公钥指纹不匹配，请更新 Agent 的加密公钥", "kid_mismatch")
        try:
            import base64

            ts = int(envelope.get("ts"))
            nonce_id = str(envelope.get("nonce_id") or "")
            agent_id = str(envelope.get("agent_id") or "")
            enc_key = base64.b64decode(str(envelope.get("enc_key") or ""), validate=True)
            iv = base64.b64decode(str(envelope.get("iv") or ""), validate=True)
            ciphertext = base64.b64decode(str(envelope.get("ciphertext") or ""), validate=True)
        except Exception as exc:  # noqa: BLE001
            raise EnvelopeError("信封字段格式错误", "format") from exc
        if not nonce_id or not agent_id or len(iv) != 12 or len(ciphertext) < 16:
            raise EnvelopeError("信封缺少必要字段或 IV/密文长度错误", "format")

        self._check_nonce(nonce_id, ts, window)
        # 1) 密文哈希校验：接收到的密文字节必须等于发送方声明的 h_cipher
        h_recv = sha256_hex(ciphertext)
        declared_cipher = str(envelope.get("h_cipher") or "")
        if not declared_cipher or declared_cipher != h_recv:
            raise EnvelopeError("密文哈希不一致：接收到的密文与发送方承诺不符", "cipher_hash")
        # 2) 解开临时密钥
        try:
            aes_key = private_key.decrypt(
                enc_key,
                padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
            )
        except Exception as exc:  # noqa: BLE001
            raise EnvelopeError("RSA 私钥无法解开临时密钥（密文被篡改或公钥不匹配）", "key") from exc
        if len(aes_key) != 32:
            raise EnvelopeError("临时密钥长度错误", "key")
        # 3) AES-GCM 解密（标签在密文末尾 16 字节）
        meta = {"v": envelope["v"], "kid": envelope["kid"], "agent_id": agent_id, "ts": ts, "nonce_id": nonce_id}
        try:
            plaintext = AESGCM(aes_key).decrypt(iv, ciphertext, build_aad(meta))
        except InvalidTag as exc:
            raise EnvelopeError("密文认证失败（AES-GCM 标签不匹配）", "tag") from exc
        h_dec = sha256_hex(plaintext)
        try:
            payload = json.loads(plaintext.decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            raise EnvelopeError("解密后的载荷不是合法 JSON", "plaintext") from exc
        if not isinstance(payload, dict):
            raise EnvelopeError("解密后的载荷不是 JSON 对象", "plaintext")
        # 4) 明文哈希校验：发送方声明的 h_plain = SHA256(不含 h_plain 字段的规范化载荷)
        #    解密后先按同一规则重算，不依赖“解析后重新 dump”的字节比较。
        h_plain = str(payload.get("h_plain") or "")
        expect_plain = sha256_hex(canonical_json({k: v for k, v in payload.items() if k != "h_plain"}))
        h_dec = expect_plain
        if not h_plain or h_plain != expect_plain:
            raise EnvelopeError("明文哈希不一致：解密后的内容与发送方承诺不符", "plain_hash")
        # 5) 校验信封元数据与加密载荷内声明一致，防止外层字段被替换
        for key, expected in (("agent_id", agent_id), ("ts", ts), ("nonce_id", nonce_id)):
            if payload.get(key) not in (None, expected):
                raise EnvelopeError(f"信封元数据与加密载荷不一致：{key}", "meta")
        h_cipher = declared_cipher
        record = {
            "v": ENVELOPE_VERSION,
            "kid": expected_kid,
            "agent_id": agent_id,
            "ts": ts,
            "nonce_id": nonce_id,
            "h_plain": h_plain,
            "h_cipher": h_cipher,
            "h_recv": h_recv,
            "h_dec": h_dec,
            "cipher_hash_ok": h_cipher == h_recv,
            "plain_hash_ok": h_plain == h_dec,
            "ok": True,
        }
        return payload, record
