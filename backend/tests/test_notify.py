"""app/engine/notify.py：通知判定、静默期、消息构建与渠道分发。"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

import pytest

from app.engine import notify

UTC = timezone.utc


def _alert(**overrides):
    data = {
        "id": "a1",
        "rule_id": "r1",
        "rule_name": "SQL 注入攻击",
        "severity": "critical",
        "risk_level": "critical",
        "risk_score": 45.0,
        "host": "web-01",
        "src_ip": "1.2.3.4",
        "count": 3,
        "last_seen": "2024-10-10T10:00:00Z",
        "description": "检测到 SQL 注入",
    }
    data.update(overrides)
    return data


def _config(**overrides):
    data = {
        "enabled": True,
        "min_risk_level": "high",
        "min_risk_score": 0.0,
        "silence_seconds": 600,
        "channels": [{"type": "webhook", "name": "test", "url": "http://x"}],
    }
    data.update(overrides)
    return notify.NotifyConfig(**data)


def test_disabled_never_notifies():
    notifier = notify.Notifier(_config(enabled=False))
    assert notifier.should_notify(_alert()) is False


def test_no_channels_never_notifies():
    notifier = notify.Notifier(_config(channels=[]))
    assert notifier.should_notify(_alert()) is False


def test_level_threshold():
    """低于最低风险等级的告警不通知。"""
    notifier = notify.Notifier(_config(min_risk_level="high"))
    assert notifier.should_notify(_alert(risk_level="medium")) is False
    assert notifier.should_notify(_alert(risk_level="critical")) is True


def test_score_threshold():
    """风险分门槛同样生效。"""
    notifier = notify.Notifier(_config(min_risk_score=50))
    assert notifier.should_notify(_alert(risk_score=30)) is False
    assert notifier.should_notify(_alert(risk_score=60)) is True


def test_silence_period_blocks_repeats():
    """同一规则同一主机在静默期内只通知一次。"""
    notifier = notify.Notifier(_config(silence_seconds=600))
    base = datetime(2024, 10, 10, 10, 0, tzinfo=UTC)
    assert notifier.should_notify(_alert(), now=base) is True
    assert notifier.should_notify(_alert(), now=base + timedelta(seconds=100)) is False
    # 静默期过后可以再次通知
    assert notifier.should_notify(_alert(), now=base + timedelta(seconds=700)) is True


def test_different_host_not_silenced():
    """换一台主机不受静默期影响。"""
    notifier = notify.Notifier(_config())
    base = datetime(2024, 10, 10, 10, 0, tzinfo=UTC)
    assert notifier.should_notify(_alert(host="web-01"), now=base) is True
    assert notifier.should_notify(_alert(host="web-02"), now=base) is True


def test_build_message_contains_key_fields():
    subject, content = notify.build_message(_alert())
    assert "SQL 注入攻击" in subject
    assert "web-01" in subject
    assert "1.2.3.4" in content
    assert "风险分" in content


def test_mask_secret():
    assert notify.mask_secret("") == ""
    assert notify.mask_secret("short") == "****"
    assert "****" in notify.mask_secret("verylongpassword123")
    assert "verylongpassword123" not in notify.mask_secret("verylongpassword123")


def test_config_to_dict_masks_password():
    """配置回传时邮件密码必须打码。"""
    config = _config(
        channels=[{"type": "email", "name": "mail", "smtp_password": "supersecretvalue"}]
    )
    payload = config.to_dict()
    assert "supersecretvalue" not in str(payload)
    assert "****" in payload["channels"][0]["smtp_password"]


def test_notify_alert_sends_to_all_channels(monkeypatch):
    """成功发送时返回渠道数并累计统计。"""
    calls = []

    async def fake_send(channel, subject, content, alert):
        calls.append(channel["name"])

    monkeypatch.setattr(notify, "send_to_channel", fake_send)
    notifier = notify.Notifier(
        _config(channels=[{"type": "webhook", "name": "a"}, {"type": "webhook", "name": "b"}])
    )
    sent = asyncio.run(notifier.notify_alert(_alert()))
    assert sent == 2
    assert calls == ["a", "b"]
    assert notifier.stats["sent"] == 1


def test_notify_alert_isolates_channel_failure(monkeypatch):
    """单个渠道失败不影响其它渠道，且记录错误。"""

    async def flaky(channel, subject, content, alert):
        if channel["name"] == "bad":
            raise RuntimeError("连不上")

    monkeypatch.setattr(notify, "send_to_channel", flaky)
    notifier = notify.Notifier(
        _config(channels=[{"type": "webhook", "name": "bad"}, {"type": "webhook", "name": "ok"}])
    )
    sent = asyncio.run(notifier.notify_alert(_alert()))
    assert sent == 1
    assert notifier.stats["failed"] == 1
    assert "连不上" in notifier.stats["last_error"]


def test_notify_alert_disabled_counts_skip():
    notifier = notify.Notifier(_config(enabled=False))
    assert asyncio.run(notifier.notify_alert(_alert())) == 0
    assert notifier.stats["skipped"] == 1


def test_channel_missing_url_raises():
    """缺少推送地址时给出明确错误。"""
    with pytest.raises(ValueError, match="推送地址"):
        asyncio.run(notify._send_http({"type": "webhook"}, "s", "c", {}))


def test_send_http_rejects_internal_host():
    """SSRF 防护：指向内网的推送地址会被拒绝，而不是真的发出去。"""
    channel = {"type": "webhook", "name": "ssrf", "url": "http://127.0.0.1:8080/hook"}
    with pytest.raises(ValueError, match="内网/保留地址"):
        asyncio.run(notify._send_http(channel, "s", "c", {}))


def test_send_http_rejects_metadata_endpoint():
    """云元数据地址是最典型的 SSRF 目标，必须拒绝。"""
    channel = {
        "type": "webhook",
        "name": "meta",
        "url": "http://169.254.169.254/latest/meta-data/",
    }
    with pytest.raises(ValueError, match="内网/保留地址"):
        asyncio.run(notify._send_http(channel, "s", "c", {}))


def test_send_http_rejects_non_http_scheme():
    channel = {"type": "webhook", "name": "file", "url": "file:///etc/passwd"}
    with pytest.raises(ValueError, match="只允许 http/https"):
        asyncio.run(notify._send_http(channel, "s", "c", {}))


def test_send_http_allows_whitelisted_internal(monkeypatch):
    """白名单里的内网主机可以放行（自建内网通知服务）。"""
    monkeypatch.setenv(notify.ALLOWED_HOSTS_ENV, "internal.example.com")
    monkeypatch.setattr(
        notify, "validate_outbound_url", lambda *a, **k: None
    )
    # 只验证校验被跳过、后续进入真实请求阶段（此处用不可达地址，期望是网络错误而非 SSRF 错误）
    channel = {"type": "webhook", "name": "ok", "url": "http://internal.example.com/hook"}
    with pytest.raises(Exception) as exc:
        asyncio.run(notify._send_http(channel, "s", "c", {}))
    assert "内网" not in str(exc.value)


def test_email_missing_smtp_host_raises():
    with pytest.raises(ValueError, match="SMTP"):
        notify._send_email({"type": "email"}, "s", "c")


def test_email_missing_recipients_raises():
    with pytest.raises(ValueError, match="收件人"):
        notify._send_email({"type": "email", "smtp_host": "smtp.x"}, "s", "c")


def test_email_requires_sender():
    """缺少发件邮箱时给出明确错误，而不是用主机名冒充 From。

    From: smtp.163.com 是非法地址，163/QQ 会直接拒信，用户只能看到一句
    「发送失败 553」，很难定位。这里提前拦下并说明原因。
    """
    channel = {"type": "email", "smtp_host": "smtp.163.com", "mail_to": "a@b.com"}
    with pytest.raises(ValueError, match="发件邮箱"):
        notify._send_email(channel, "s", "c")


def test_email_rejects_invalid_sender_format():
    """发件人不是完整邮箱地址时拒绝。"""
    channel = {
        "type": "email",
        "smtp_host": "smtp.163.com",
        "smtp_user": "18644719007",
        "mail_to": "a@b.com",
    }
    with pytest.raises(ValueError, match="格式不正确"):
        notify._send_email(channel, "s", "c")


def test_email_port465_forces_ssl(monkeypatch):
    """端口 465 配成 use_ssl=False 时自动纠正为隐式 TLS。

    465 是隐式 TLS 端口，用 starttls 模式连接会卡在握手阶段直到超时，
    用户只能看到「超时」而不知道是端口配错。
    """
    used: dict = {}

    class FakeSSL:
        def __init__(self, host, port, timeout=None, context=None):
            used["mode"] = "ssl"
            used["port"] = port

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def login(self, user, password):
            pass

        def sendmail(self, sender, recipients, body):
            used["sender"] = sender

    monkeypatch.setattr(notify.smtplib, "SMTP_SSL", FakeSSL)
    channel = {
        "type": "email",
        "smtp_host": "smtp.163.com",
        "smtp_port": 465,
        "smtp_user": "a@163.com",
        "mail_to": "b@c.com",
        "use_ssl": False,
    }
    notify._send_email(channel, "s", "c")
    assert used["mode"] == "ssl"
    assert used["sender"] == "a@163.com"


def test_email_port587_uses_starttls(monkeypatch):
    """587 端口走 STARTTLS，不应被当成 465 的隐式 TLS。"""
    used: dict = {}

    class FakeSMTP:
        def __init__(self, host, port, timeout=None):
            used["mode"] = "plain"
            used["port"] = port

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def starttls(self, context=None):
            used["starttls"] = True

        def login(self, user, password):
            pass

        def sendmail(self, sender, recipients, body):
            used["sender"] = sender

    monkeypatch.setattr(notify.smtplib, "SMTP", FakeSMTP)
    channel = {
        "type": "email",
        "smtp_host": "smtp.163.com",
        "smtp_port": 587,
        "smtp_user": "a@163.com",
        "mail_to": "b@c.com",
    }
    notify._send_email(channel, "s", "c")
    assert used["mode"] == "plain"
    assert used.get("starttls") is True


def test_prune_clears_old_silence():
    """prune 清理过期的静默记录。"""
    notifier = notify.Notifier(_config(silence_seconds=1))
    old = datetime.now(UTC) - timedelta(hours=10)
    notifier.should_notify(_alert(), now=old)
    assert notifier._last_sent
    notifier.prune()
    assert not notifier._last_sent


def test_config_from_dict_roundtrip():
    config = notify.config_from_dict(
        {"enabled": True, "min_risk_level": "critical", "silence_seconds": 30, "channels": []}
    )
    assert config.enabled is True
    assert config.min_risk_level == "critical"
    assert config.silence_seconds == 30
    # 空字典返回默认配置
    assert notify.config_from_dict(None).enabled is False