"""多用户联动测试：资产责任人绑定、漏洞/合规/报表按主机范围、静默范围、邮件按主机路由。"""
from __future__ import annotations

import asyncio

import pytest

from app.assets.store import AssetStore
from app.engine.notify import Notifier, NotifyConfig
from app.ops.store import OperationsStore
from app.system.store import SystemStore


@pytest.fixture
def system(tmp_path):
    store = SystemStore(str(tmp_path / "system.db"))
    yield store
    store.close()


@pytest.fixture
def ops(tmp_path):
    assets = AssetStore(str(tmp_path / "ops.db"))
    yield OperationsStore(assets.connection, assets.lock)
    assets.close()


# ---------------- 资产责任人绑定 ----------------


def test_set_host_owner_binds_and_moves(system):
    system.create_user("alice", "AlicePass123", role="operator", must_change=False)
    system.create_user("bob", "BobPass123", role="operator", must_change=False)

    assert system.set_host_owner("web-01", "alice") == "alice"
    assert system.user_hosts("alice") == ["web-01"]

    # 换责任人：旧账号的绑定被移除
    assert system.set_host_owner("web-01", "bob") == "bob"
    assert system.user_hosts("alice") == []
    assert system.user_hosts("bob") == ["web-01"]

    # 非系统账号（普通姓名文本）或空：不触碰已绑定的手工分配（保持归属不变）
    assert system.set_host_owner("web-01", "张三") is None
    assert system.user_hosts("bob") == ["web-01"]
    assert system.set_host_owner("web-01", "") is None
    assert system.user_hosts("bob") == ["web-01"]


def test_host_owners_and_email_for_host(system):
    system.create_user("alice", "AlicePass123", role="operator", email="alice@example.com", must_change=False)
    system.create_user("bob", "BobPass123", role="operator", must_change=False)
    system.create_user("carol", "CarolPass123", role="operator", email="carol@example.com", must_change=False)
    system.update_user("carol", enabled=False)
    system.create_user("sub", "SubPass123", role="viewer", must_change=False)
    system.set_user_hosts("sub", ["web-01"])
    system.set_host_owner("web-01", "alice")  # 会清除 web-01 上的旧绑定
    assert system.host_owners().get("web-01") == "alice"
    assert system.email_for_host("web-01") == ["alice@example.com"]
    assert system.email_for_host("db-01") == []


# ---------------- 漏洞范围 ----------------


def test_vulns_list_and_stats_scoped(ops):
    ops.add_vuln({"title": "web 漏洞", "hostname": "web-01", "cvss": 9.0})
    ops.add_vuln({"title": "db 漏洞", "hostname": "db-01", "cvss": 8.0})
    ops.add_vuln({"title": "无主机漏洞", "cvss": 5.0})

    total, items = ops.list_vulns(hostnames=["web-01"])
    assert total == 1 and items[0]["hostname"] == "web-01"
    total, items = ops.list_vulns(hostnames=[])
    assert total == 0 and items == []
    total, items = ops.list_vulns()
    assert total == 3

    stats = ops.vuln_stats(["web-01"])
    assert stats["total"] == 1
    assert stats["by_host"][0]["hostname"] == "web-01"
    assert ops.vuln_stats([])["total"] == 0


# ---------------- 合规范围 ----------------


def test_compliance_scoped(ops):
    results = [
        {"hostname": "web-01", "item_id": "x", "title": "X", "status": "pass", "baseline": "cis", "detail": ""},
        {"hostname": "db-01", "item_id": "x", "title": "X", "status": "fail", "baseline": "cis", "detail": ""},
    ]
    ops.save_compliance(results, "cis")
    assert len(ops.list_compliance("cis", ["web-01"])) == 1
    assert ops.list_compliance("cis", []) == []
    assert ops.compliance_stats(["web-01"])["total"] == 1
    assert ops.compliance_stats(["web-01"])["passed"] == 1
    assert ops.compliance_stats([])["total"] == 0


# ---------------- 邮件按主机路由 ----------------


def test_asset_stats_scoped(tmp_path):
    """资产统计必须按可见主机过滤，不能泄露全量。"""
    assets = AssetStore(str(tmp_path / "ops.db"))
    try:
        assets.create({"hostname": "web-01", "asset_type": "web", "importance": 4})
        assets.create({"hostname": "db-01", "asset_type": "database", "importance": 5})
        all_stats = assets.stats()
        assert all_stats["total"] == 2
        scoped = assets.stats(["web-01"])
        assert scoped["total"] == 1
        assert scoped["by_type"].get("web") == 1
        assert "database" not in scoped["by_type"]
        empty = assets.stats([])
        assert empty["total"] == 0 and empty["by_type"] == {}
    finally:
        assets.close()


def test_ticket_stats_scoped(tmp_path):
    from app.tickets.store import TicketStore

    assets = AssetStore(str(tmp_path / "ops.db"))
    try:
        tickets = TicketStore(assets.connection, assets.lock)
        tickets.create(title="web ticket", host="web-01", severity="high")
        tickets.create(title="db ticket", host="db-01", severity="high")
        assert tickets.stats()["total"] == 2
        scoped = tickets.stats(["web-01"])
        assert scoped["total"] == 1
        assert sum(scoped["by_status"].values()) == 1
        assert tickets.stats([])["total"] == 0
    finally:
        assets.close()


def test_upload_batches_scoped(tmp_path):
    from app.storage.sqlite_client import SQLiteStorage

    storage = SQLiteStorage(str(tmp_path / "siem.db"))
    try:
        asyncio.run(storage.record_upload_batch({"batch_id": "b1", "host": "web-01", "source_type": "ssh", "filename": "a.log"}))
        asyncio.run(storage.record_upload_batch({"batch_id": "b2", "host": "db-01", "source_type": "ssh", "filename": "b.log"}))
        all_batches = asyncio.run(storage.list_upload_batches(page=1, size=20))
        assert all_batches["total"] == 2
        scoped = asyncio.run(storage.list_upload_batches(page=1, size=20, hostnames=["web-01"]))
        assert scoped["total"] == 1
        assert scoped["items"][0]["host"] == "web-01"
        empty = asyncio.run(storage.list_upload_batches(page=1, size=20, hostnames=[]))
        assert empty["total"] == 0 and empty["items"] == []
    finally:
        asyncio.run(storage.close())


def test_email_recipients_include_host_owner(system):
    system.create_user("alice", "AlicePass123", role="operator", email="alice@example.com", must_change=False)
    system.set_host_owner("web-01", "alice")
    notifier = Notifier(NotifyConfig())
    notifier.set_system(system)
    channel = {"type": "email", "name": "mail", "mail_to": "ops@example.com, alice@example.com"}
    merged = notifier._channel_for_alert(channel, notifier._owner_emails("web-01"))
    assert merged["mail_to"] == "ops@example.com, alice@example.com"
    non_email = notifier._channel_for_alert({"type": "webhook", "url": "http://x"}, ["a@x.com"])
    assert non_email.get("mail_to") is None
    # 无主机或无负责人：原渠道不变
    unchanged = notifier._channel_for_alert(channel, notifier._owner_emails("db-01"))
    assert unchanged["mail_to"] == "ops@example.com, alice@example.com"
