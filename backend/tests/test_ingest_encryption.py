"""加密上报（数字信封）测试：RSA-OAEP + AES-256-GCM + 四份哈希完整性。"""
from __future__ import annotations

import base64
import json
import sys
import time
from pathlib import Path

import pytest

from app.engine.ingest_envelope import EnvelopeError, IngestCrypto, canonical_json, sha256_hex

AGENT_DIR = Path(__file__).resolve().parents[2] / "agent"
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

import ingest_crypto as agent_crypto  # noqa: E402


@pytest.fixture
def crypto(tmp_path):
    c = IngestCrypto(tmp_path)
    c.ensure_keys()
    return c


def _enveloper(crypto: IngestCrypto):
    return agent_crypto.IngestEnveloper(crypto.public_key_pem(), "web-01-agent")


def _payload(events=None):
    return {
        "host": "web-01",
        "source_type": "ssh",
        "events": events if events is not None else [{"raw": "Failed password for root from 8.8.8.8"}],
    }


def test_keys_generated_and_persisted(crypto, tmp_path):
    info = crypto.info()
    assert info["algorithm"] == "rsa-oaep-sha256+aes-256-gcm"
    assert info["kid"].startswith("sha256:")
    assert "BEGIN PUBLIC KEY" in info["public_key_pem"]
    assert (tmp_path / "ingest_private.pem").exists()
    assert (tmp_path / "ingest_public.pem").exists()
    # 重载后指纹一致
    c2 = IngestCrypto(tmp_path)
    assert c2.kid() == crypto.kid()


def test_seal_and_open_valid_envelope(crypto):
    enveloper = _enveloper(crypto)
    envelope = enveloper.seal(_payload())
    payload, record = crypto.open_envelope(envelope)
    assert payload["host"] == "web-01" and payload["source_type"] == "ssh"
    assert len(payload["events"]) == 1
    assert record["ok"] and record["cipher_hash_ok"] and record["plain_hash_ok"]
    # 四份哈希都在记录里，且对应关系正确
    assert record["h_cipher"] == record["h_recv"] == sha256_hex(base64.b64decode(envelope["ciphertext"]))
    assert record["h_plain"] == payload["h_plain"]
    assert record["h_dec"] == record["h_plain"]


def test_tampered_ciphertext_rejected(crypto):
    envelope = _enveloper(crypto).seal(_payload())
    raw = base64.b64decode(envelope["ciphertext"])
    tampered = bytearray(raw)
    tampered[0] ^= 0xFF
    envelope["ciphertext"] = base64.b64encode(bytes(tampered)).decode()
    with pytest.raises(EnvelopeError) as exc:
        crypto.open_envelope(envelope)
    assert exc.value.code in ("cipher_hash", "tag")


def test_tampered_ciphertext_with_recomputed_hash_rejected_by_gcm(crypto):
    envelope = _enveloper(crypto).seal(_payload())
    raw = bytearray(base64.b64decode(envelope["ciphertext"]))
    raw[0] ^= 0xFF
    envelope["ciphertext"] = base64.b64encode(bytes(raw)).decode()
    envelope["h_cipher"] = sha256_hex(bytes(raw))
    with pytest.raises(EnvelopeError):
        crypto.open_envelope(envelope)


def test_tampered_plaintext_hash_rejected(crypto):
    envelope = _enveloper(crypto).seal(_payload())
    # 篡改外层字段（AAD 绑定，GCM 校验失败）
    envelope["ts"] = envelope["ts"] + 1
    with pytest.raises(EnvelopeError):
        crypto.open_envelope(envelope)


def test_wrong_kid_rejected(crypto):
    envelope = _enveloper(crypto).seal(_payload())
    envelope["kid"] = "sha256:0000000000000000"
    with pytest.raises(EnvelopeError) as exc:
        crypto.open_envelope(envelope)
    assert exc.value.code == "kid_mismatch"


def test_replay_rejected(crypto):
    enveloper = _enveloper(crypto)
    envelope = enveloper.seal(_payload())
    crypto.open_envelope(envelope)
    with pytest.raises(EnvelopeError) as exc:
        crypto.open_envelope(envelope)
    assert exc.value.code == "replay"


def test_expired_envelope_rejected(crypto):
    envelope = _enveloper(crypto).seal(_payload(), ts=int(time.time()) - 3600)
    with pytest.raises(EnvelopeError) as exc:
        crypto.open_envelope(envelope, window=300)
    assert exc.value.code == "expired"


def test_rotate_breaks_old_public_key(crypto):
    old = _enveloper(crypto)
    envelope = old.seal(_payload())
    crypto.rotate()
    # 旧公钥加密的信封在新 kid 下被拒绝
    with pytest.raises(EnvelopeError) as exc:
        crypto.open_envelope(envelope)
    assert exc.value.code == "kid_mismatch"
    new_enveloper = _enveloper(crypto)
    new_env = new_enveloper.seal(_payload())
    payload, _ = crypto.open_envelope(new_env)
    assert payload["host"] == "web-01"


def test_outbox_encrypts_cached_logs_at_rest(tmp_path):
    from agent_extras import Outbox

    box = Outbox(tmp_path, seal_secret="agent-token")
    assert box.append("ssh", [{"raw": "Failed password for root secret"}] ) == 1
    raw = (tmp_path / "outbox.jsonl").read_text(encoding="utf-8")
    assert "secret" not in raw and "aes-256-gcm-local" in raw
    assert box.count() == 1
    assert box._read_lines()[0]["events"][0]["raw"] == "Failed password for root secret"
    # 不同令牌派生的密钥无法解密
    assert Outbox(tmp_path, seal_secret="other-token").count() == 0
    # 未配置密钥时保持明文兼容
    plain = Outbox(tmp_path / "plain", seal_secret=None)
    plain.append("ssh", [{"raw": "plain line"}])
    assert "plain line" in (tmp_path / "plain" / "outbox.jsonl").read_text(encoding="utf-8")


def test_resolve_public_key_inline_and_file(tmp_path):
    key_pem = "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----"
    pem, kid = agent_crypto.resolve_public_key({"ingest_public_key": key_pem})
    assert pem == key_pem and kid.startswith("sha256:")
    key_file = tmp_path / "pub.pem"
    key_file.write_text(key_pem, encoding="utf-8")
    pem2, kid2 = agent_crypto.resolve_public_key({"ingest_public_key_file": "pub.pem"}, tmp_path)
    assert pem2 == key_pem and kid2 == kid
    assert agent_crypto.resolve_public_key({}) is None
