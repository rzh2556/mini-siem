"""app/api/notify.py：测试接口必须回填打码密码。

回归背景：GET /notify 返回的 smtp_password 是打码的（18****tT8q），
前端把渠道对象原样 POST 到 /notify/test，后端直接拿去登录邮箱，
于是稳定返回 535 authentication failed——用户会误以为授权码错了，
实际是打码串被当成了真实密码。

保存接口（PUT /notify）有 _merge_channels 处理「含 * 即未修改」，
测试接口漏了同样的逻辑，属于典型的漏改。
"""
from __future__ import annotations

import asyncio

import pytest

from app.api import notify as notify_api
from app.engine import notify as notify_engine
from app.engine.notify import NotifyConfig
from app.models.schemas import NotifyChannel


class FakeNotifier:
    """记录测试时实际传入的渠道参数。"""

    def __init__(self, channels: list[dict]) -> None:
        self.config = NotifyConfig(enabled=True, channels=channels)
        self.received: dict | None = None

    async def test_channel(self, channel: dict):
        self.received = dict(channel)
        return True, "发送成功"


@pytest.fixture
def fake_state(monkeypatch):
    """替换全局 state.notifier，并让 _check_urls 跳过网络校验。"""

    def install(channels: list[dict]) -> FakeNotifier:
        notifier = FakeNotifier(channels)
        monkeypatch.setattr(notify_api.state, "notifier", notifier)
        monkeypatch.setattr(notify_api, "_check_urls", _noop_check)
        return notifier

    return install


async def _noop_check(channels):
    return None


def _email_channel(password: str | None, name: str = "郑博邮件") -> dict:
    return {
        "type": "email",
        "name": name,
        "smtp_host": "smtp.163.com",
        "smtp_port": 465,
        "smtp_user": "18644719007@163.com",
        "smtp_password": password,
        "mail_to": "18644719007@163.com",
        "use_ssl": True,
    }


def test_masked_password_is_replaced(fake_state):
    """打码密码应被替换为库里的真实密码（核心修复）。"""
    notifier = fake_state([_email_channel("REALAUTHCODE1234")])
    masked = notify_engine.mask_secret("REALAUTHCODE1234")

    payload = NotifyChannel(**_email_channel(masked))
    asyncio.run(notify_api.test_channel(payload))

    assert notifier.received is not None
    assert notifier.received["smtp_password"] == "REALAUTHCODE1234"
    assert "*" not in notifier.received["smtp_password"]


def test_real_password_not_overwritten(fake_state):
    """用户重新输入真实密码时，应使用新密码，不能被库里的旧值覆盖。"""
    notifier = fake_state([_email_channel("OLDPASSWORD")])

    payload = NotifyChannel(**_email_channel("NEWPASSWORD"))
    asyncio.run(notify_api.test_channel(payload))

    assert notifier.received is not None
    assert notifier.received["smtp_password"] == "NEWPASSWORD"


def test_fallback_to_single_stored_channel(fake_state):
    """改名后按名字匹配不到时，若库里只有一个渠道则复用其密码。"""
    notifier = fake_state([_email_channel("REALAUTHCODE1234", name="旧名字")])
    masked = notify_engine.mask_secret("REALAUTHCODE1234")

    payload = NotifyChannel(**_email_channel(masked, name="新名字"))
    asyncio.run(notify_api.test_channel(payload))

    assert notifier.received is not None
    assert notifier.received["smtp_password"] == "REALAUTHCODE1234"


def test_no_match_returns_none(fake_state):
    """多个渠道且名称对不上时不乱猜，置为 None 交由 SMTP 给出准确错误。"""
    notifier = fake_state(
        [
            _email_channel("AAA111", name="渠道A"),
            _email_channel("BBB222", name="渠道B"),
        ]
    )
    masked = notify_engine.mask_secret("BBB222")

    payload = NotifyChannel(**_email_channel(masked, name="渠道C"))
    asyncio.run(notify_api.test_channel(payload))

    assert notifier.received is not None
    assert notifier.received["smtp_password"] is None


def test_no_stored_channels(fake_state):
    """库里没有任何渠道时不应崩溃。"""
    notifier = fake_state([])
    masked = notify_engine.mask_secret("SOMEPASSWORD")

    payload = NotifyChannel(**_email_channel(masked))
    asyncio.run(notify_api.test_channel(payload))

    assert notifier.received is not None
    assert notifier.received["smtp_password"] is None


def test_none_notifier_does_not_crash(monkeypatch):
    """通知模块未就绪时 _stored_password 返回 None 而不是抛异常。"""
    monkeypatch.setattr(notify_api.state, "notifier", None)
    assert notify_api._stored_password("任意名字") is None


def test_stored_password_matches_by_name(fake_state):
    """按名称精确匹配到对应渠道的密码。"""
    fake_state(
        [
            _email_channel("AAA111", name="邮件A"),
            _email_channel("BBB222", name="邮件B"),
        ]
    )
    assert notify_api._stored_password("邮件B") == "BBB222"
    assert notify_api._stored_password("邮件A") == "AAA111"