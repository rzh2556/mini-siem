"""多用户、角色与主机数据范围测试。"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone

import pytest

from app.assets.store import AssetStore
from app.engine.aggregator import AlertAggregator
from app.models.schemas import Rule
from app.storage.sqlite_client import SQLiteStorage
from app.system.store import SystemStore


@pytest.fixture
def system(tmp_path):
    store = SystemStore(str(tmp_path / "system.db"))
    yield store
    store.close()


@pytest.fixture
def storage(tmp_path):
    instance = SQLiteStorage(str(tmp_path / "siem.db"))
    yield instance
    asyncio.run(instance.close())


@pytest.fixture
def assets(tmp_path):
    store = AssetStore(str(tmp_path / "ops.db"))
    yield store
    store.close()


def test_users_table_migrates_old_schema(tmp_path):
    """老库（没有 role/display_name/enabled 列）升级时自动补列，老账号默认管理员。"""
    import sqlite3

    path = tmp_path / "old_system.db"
    conn = sqlite3.connect(str(path))
    conn.executescript(
        "CREATE TABLE users (username TEXT PRIMARY KEY, password_hash TEXT NOT NULL, "
        "must_change INTEGER NOT NULL DEFAULT 0, token_version INTEGER NOT NULL DEFAULT 0, "
        "created_at TEXT NOT NULL);"
        "INSERT INTO users VALUES ('admin', 'x', 0, 0, '2024-01-01');"
    )
    conn.commit()
    conn.close()

    store = SystemStore(str(path))
    try:
        user = store.get_user("admin")
        assert user is not None
        assert user["role"] == "admin"
        assert user["enabled"] == 1
        columns = {row["name"] for row in store._conn.execute("PRAGMA table_info(users)")}
        assert {"role", "display_name", "enabled"} <= columns
    finally:
        store.close()


def test_create_user_and_authenticate(system):
    system.ensure_admin("admin", "AdminPass123", must_change=False)
    user = system.create_user("alice", "AlicePass123", role="operator", display_name="爱丽丝", must_change=False)
    assert user["username"] == "alice"
    assert user["role"] == "operator"
    assert user["display_name"] == "爱丽丝"
    ok = system.authenticate("alice", "AlicePass123")
    assert ok is not None and ok["role"] == "operator"
    assert system.authenticate("alice", "wrong") is None


def test_duplicate_username_rejected(system):
    system.create_user("bob", "BobPass123", role="viewer")
    with pytest.raises(ValueError):
        system.create_user("bob", "OtherPass123", role="operator")


def test_disabled_user_cannot_login_and_token_invalid(system):
    system.create_user("carol", "CarolPass123", role="operator", must_change=False)
    token, _ = system.issue_token("carol")
    assert system.verify_token(token) == "carol"
    system.update_user("carol", enabled=False)
    assert system.authenticate("carol", "CarolPass123") is None
    # 停用后旧令牌立即失效
    assert system.verify_token(token) is None


def test_password_reset_invalidates_token(system):
    system.create_user("dave", "DavePass123", role="operator", must_change=False)
    token, _ = system.issue_token("dave")
    assert system.verify_token(token) == "dave"
    system.set_password("dave", "DaveNewPass123", must_change=True)
    assert system.verify_token(token) is None
    assert system.must_change_password("dave") is True


def test_user_hosts_assignment(system):
    system.create_user("erin", "ErinPass123", role="operator")
    assert system.set_user_hosts("erin", ["web-01", "web-02", "web-01", " "]) == ["web-01", "web-02"]
    assert system.user_hosts("erin") == ["web-01", "web-02"]
    assert system.set_user_hosts("erin", ["db-01"]) == ["db-01"]
    assert system.user_hosts("erin") == ["db-01"]
    system.delete_user("erin")
    assert system.user_hosts("erin") == []


def test_scope_resolution(system, monkeypatch):
    """visible_hosts / host_filter 在管理员与受限账号下的行为。"""
    from app.api import scope
    from app.state import state

    system.ensure_admin("admin", "AdminPass123", must_change=False)
    system.create_user("frank", "FrankPass123", role="operator")
    system.set_user_hosts("frank", ["web-01"])
    monkeypatch.setattr(state, "system", system)

    assert scope.visible_hosts("admin") is None  # 管理员不受限
    assert scope.visible_hosts("__api_token__") is None
    assert scope.visible_hosts("frank") == ["web-01"]

    # 管理员未指定 host 即全量
    assert scope.resolve_hosts("admin", None) is None
    assert scope.resolve_hosts("admin", "web-09") == ["web-09"]
    # 受限账号与 host 参数取交集
    assert scope.resolve_hosts("frank", None) == ["web-01"]
    assert scope.resolve_hosts("frank", "web-01") == ["web-01"]
    assert scope.resolve_hosts("frank", "web-09") == []

    assert scope.host_filter("admin") is None
    assert scope.host_filter("frank") == {"terms": {"host": ["web-01"]}}
    assert scope.host_filter("frank", "web-01") == {"terms": {"host": ["web-01"]}}
    # 无可见主机时必须得到空结果而不是全量
    assert scope.host_filter("frank", "web-09") == {"terms": {"host": ["__no_visible_host__"]}}

    system.set_user_hosts("frank", [])
    assert scope.visible_hosts("frank") == []
    assert scope.host_filter("frank") == {"terms": {"host": ["__no_visible_host__"]}}


def test_alert_query_scope_filters_by_host(storage, system, monkeypatch):
    """受限账号的告警查询只返回自己负责主机的告警。"""
    from app.api import scope
    from app.state import state

    system.ensure_admin("admin", "AdminPass123", must_change=False)
    system.create_user("grace", "GracePass123", role="operator")
    system.set_user_hosts("grace", ["web-01"])

    def _add(rule_id, host, src_ip):
        alert = {
            "rule_id": rule_id,
            "rule_name": rule_id,
            "severity": "high",
            "status": "open",
            "host": host,
            "src_ip": src_ip,
            "first_seen": datetime.now(timezone.utc).isoformat(),
            "last_seen": datetime.now(timezone.utc).isoformat(),
            "count": 1,
            "risk_score": 10.0,
            "risk_level": "high",
        }
        return asyncio.run(storage.index_alert(alert))

    web_id = _add("r1", "web-01", "1.2.3.4")
    db_id = _add("r2", "db-01", "5.6.7.8")

    monkeypatch.setattr(state, "system", system)
    monkeypatch.setattr(state, "storage", storage)

    # 管理员：全部可见
    assert scope.host_filter("admin") is None

    # 受限账号：查看 web-01 的告警
    flt = scope.host_filter("grace", "web-01")
    resp = asyncio.run(
        storage.search(index=storage.alert_index, query={"bool": {"filter": [flt]}}, page=1, size=20)
    )
    ids = {hit["_id"] for hit in resp["hits"]["hits"]}
    assert ids == {web_id}
    assert db_id not in ids

    # 指定了不属于自己的 host：结果为空
    flt = scope.host_filter("grace", "db-01")
    resp = asyncio.run(
        storage.search(index=storage.alert_index, query={"bool": {"filter": [flt]}}, page=1, size=20)
    )
    assert resp["hits"]["total"]["value"] == 0


def test_asset_list_scope_filters_assets(assets, system):
    """资产列表按主机范围过滤：受限账号只能看到自己的主机。"""
    assets.create({"hostname": "web-01", "importance": 4})
    assets.create({"hostname": "db-01", "importance": 5})

    total, items = assets.list(hostnames=["web-01"])
    assert total == 1
    assert items[0]["hostname"] == "web-01"

    # 空范围 -> 没有可见资产
    total, items = assets.list(hostnames=[])
    assert total == 0 and items == []

    # None -> 全量（管理员）
    total, items = assets.list(hostnames=None)
    assert total == 2


def test_role_requirements(system, monkeypatch):
    """require_operator 拒绝 viewer，允许 admin / operator；require_admin 仅允许 admin。"""
    from fastapi import HTTPException

    from app.api import utils as api_utils
    from app.state import state

    system.ensure_admin("admin", "AdminPass123", must_change=False)
    system.create_user("ops", "OpsPass123", role="operator", must_change=False)
    system.create_user("view", "ViewPass123", role="viewer", must_change=False)
    system.create_user("mcuser", "McPass123", role="operator", must_change=True)
    monkeypatch.setattr(state, "system", system)

    admin_token, _ = system.issue_token("admin")
    ops_token, _ = system.issue_token("ops")
    view_token, _ = system.issue_token("view")
    mc_token, _ = system.issue_token("mcuser")

    async def _call(func, token):
        return await func(authorization=f"Bearer {token}")

    assert asyncio.run(_call(api_utils.require_operator, admin_token)) == "admin"
    assert asyncio.run(_call(api_utils.require_operator, ops_token)) == "ops"
    with pytest.raises(HTTPException) as exc:
        asyncio.run(_call(api_utils.require_operator, view_token))
    assert exc.value.status_code == 403
    # 初始密码未改的账号一律拦截
    with pytest.raises(HTTPException) as exc:
        asyncio.run(_call(api_utils.require_operator, mc_token))
    assert exc.value.status_code == 403

    # require_admin 在多用户后必须严格限制为 admin 角色
    assert asyncio.run(_call(api_utils.require_admin, admin_token)) == "admin"
    for token in (ops_token, view_token):
        with pytest.raises(HTTPException) as exc:
            asyncio.run(_call(api_utils.require_admin, token))
        assert exc.value.status_code == 403
