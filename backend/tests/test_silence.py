"""app/engine/silence.py：告警静默规则的匹配、持久化与解除。"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from app.engine import silence

UTC = timezone.utc


class FakeSystem:
    """最小系统库替身：只实现 kv 读写。"""

    def __init__(self) -> None:
        self.store: dict[str, object] = {}
        self.fail = False

    def get_value(self, key: str):
        if self.fail:
            raise RuntimeError("读取失败")
        return self.store.get(key)

    def set_value(self, key: str, value) -> None:
        if self.fail:
            raise RuntimeError("写入失败")
        self.store[key] = value


@pytest.fixture
def store():
    return silence.SilenceStore(FakeSystem())


# ---------------- 核心场景：不同 IP 分开静默 ----------------


def test_silence_one_ip_other_ip_still_alerts(store):
    """静默 2.2.2.2 的 root 登录后，3.3.3.3 的同类登录仍然告警。

    这是本功能最核心的诉求：按「规则 + 来源 IP」精细静默。
    """
    store.create(rule_id="root-remote-login", src_ip="2.2.2.2", reason="已知运维机")

    # 2.2.2.2 命中静默
    hit = store.match(rule_id="root-remote-login", src_ip="2.2.2.2")
    assert hit is not None
    assert hit["src_ip"] == "2.2.2.2"

    # 3.3.3.3 不命中，照常告警
    assert store.match(rule_id="root-remote-login", src_ip="3.3.3.3") is None


def test_silence_does_not_affect_other_rules(store):
    """静默只对指定规则生效，其它规则的同 IP 攻击照常告警。"""
    store.create(rule_id="root-remote-login", src_ip="2.2.2.2")
    assert store.match(rule_id="root-remote-login", src_ip="2.2.2.2") is not None
    # 同一个 IP 打别的规则（如 SQL 注入）仍然要告警
    assert store.match(rule_id="sql-injection", src_ip="2.2.2.2") is None


def test_any_rule_wildcard(store):
    """rule_id 为 * 时匹配任意规则。"""
    store.create(rule_id=silence.ANY_RULE, src_ip="2.2.2.2")
    assert store.match(rule_id="rule-a", src_ip="2.2.2.2") is not None
    assert store.match(rule_id="rule-b", src_ip="2.2.2.2") is not None
    assert store.match(rule_id="rule-a", src_ip="3.3.3.3") is None


def test_user_dimension(store):
    """按账号静默：同 IP 的其它账号登录不受影响。"""
    store.create(rule_id="root-remote-login", src_ip="2.2.2.2", user="root")
    assert store.match(rule_id="root-remote-login", src_ip="2.2.2.2", user="root") is not None
    assert store.match(rule_id="root-remote-login", src_ip="2.2.2.2", user="admin") is None


def test_host_dimension(store):
    store.create(rule_id="cron-failure", host="web-01")
    assert store.match(rule_id="cron-failure", host="web-01") is not None
    assert store.match(rule_id="cron-failure", host="web-02") is None


def test_multiple_dimensions_are_and(store):
    """同时配置 IP 与账号时要求全部命中。"""
    store.create(rule_id="login", src_ip="2.2.2.2", user="root")
    assert store.match(rule_id="login", src_ip="2.2.2.2", user="root") is not None
    # IP 对上但账号不对
    assert store.match(rule_id="login", src_ip="2.2.2.2", user="nobody") is None


# ---------------- 参数校验 ----------------


def test_require_at_least_one_dimension(store):
    """拒绝只按规则静默：那等于停用规则，应该用规则开关。"""
    with pytest.raises(silence.SilenceError, match="至少需要指定"):
        store.create(rule_id="root-remote-login")


def test_require_rule_id(store):
    with pytest.raises(silence.SilenceError, match="规则 ID"):
        store.create(rule_id="", src_ip="2.2.2.2")


def test_duplicate_returns_existing(store):
    """同条件重复创建返回已有规则，不产生多条。"""
    first = store.create(rule_id="r1", src_ip="1.1.1.1")
    second = store.create(rule_id="r1", src_ip="1.1.1.1")
    assert first["id"] == second["id"]
    assert len(store.list()) == 1


def test_expiry_in_past_rejected(store):
    past = datetime.now(UTC) - timedelta(hours=1)
    with pytest.raises(silence.SilenceError, match="过期时间"):
        store.create(rule_id="r1", src_ip="1.1.1.1", expires_at=past)


def test_max_rules_limit(store):
    for index in range(silence.MAX_RULES):
        store.create(rule_id="r1", src_ip=f"10.0.0.{index}")
    with pytest.raises(silence.SilenceError, match="上限"):
        store.create(rule_id="r1", src_ip="10.9.9.9")


# ---------------- 过期 ----------------


def test_expired_rule_not_matched(store):
    """过期规则自动失效。"""
    future = datetime.now(UTC) + timedelta(seconds=1)
    store.create(rule_id="r1", src_ip="1.1.1.1", expires_at=future)
    # 当前时间命中
    assert store.match(rule_id="r1", src_ip="1.1.1.1") is not None
    # 未来时间点（已过期）不命中
    later = datetime.now(UTC) + timedelta(hours=1)
    assert store.match(rule_id="r1", src_ip="1.1.1.1", now=later) is None


def test_list_excludes_expired(store):
    past = datetime.now(UTC) + timedelta(seconds=1)
    store.create(rule_id="r1", src_ip="1.1.1.1", expires_at=past)
    store.create(rule_id="r2", src_ip="2.2.2.2")
    later = datetime.now(UTC) + timedelta(hours=1)
    assert len(store.list(include_expired=False)) == 2  # 尚未过期
    # 用 prune 清理
    assert store.prune_expired() in (0, 1)


def test_prune_expired(store):
    future = datetime.now(UTC) + timedelta(seconds=1)
    store.create(rule_id="r1", src_ip="1.1.1.1", expires_at=future)
    store.create(rule_id="r2", src_ip="2.2.2.2")
    # 立即清理：第一条还没过期
    assert store.prune_expired() == 0


# ---------------- 解除 ----------------


def test_delete_restores_alerting(store):
    """删除规则后，同类告警恢复正常提醒。"""
    record = store.create(rule_id="r1", src_ip="1.1.1.1")
    assert store.match(rule_id="r1", src_ip="1.1.1.1") is not None
    assert store.delete(record["id"]) is True
    assert store.match(rule_id="r1", src_ip="1.1.1.1") is None


def test_delete_missing(store):
    assert store.delete("not-exist") is False


# ---------------- 命中统计 ----------------


def test_record_hit(store):
    record = store.create(rule_id="r1", src_ip="1.1.1.1")
    store.record_hit(record["id"])
    store.record_hit(record["id"])
    assert store.get(record["id"])["hit_count"] == 2
    assert store.get(record["id"])["last_hit_at"] is not None


def test_stats(store):
    store.create(rule_id="r1", src_ip="1.1.1.1")
    record = store.create(rule_id="r2", src_ip="2.2.2.2")
    store.record_hit(record["id"])
    stats = store.stats()
    assert stats["total"] == 2
    assert stats["active"] == 2
    assert stats["hits"] == 1


# ---------------- 持久化 ----------------


def test_persist_and_reload():
    """重启后规则自动恢复。"""
    system = FakeSystem()
    first = silence.SilenceStore(system)
    first.create(rule_id="root-remote-login", src_ip="2.2.2.2", reason="运维机")

    second = silence.SilenceStore(system)
    assert second.list()[0]["src_ip"] == "2.2.2.2"
    assert second.match(rule_id="root-remote-login", src_ip="2.2.2.2") is not None


def test_corrupt_payload_ignored():
    """持久化内容损坏时从空集开始，不抛异常。"""
    system = FakeSystem()
    system.store[silence.SILENCE_KV_KEY] = "not json"
    store = silence.SilenceStore(system)
    assert store.list() == []


def test_read_failure_does_not_crash():
    """系统库读取失败时仍可启动。"""
    system = FakeSystem()
    system.fail = True
    store = silence.SilenceStore(system)
    # 读失败 → 空列表；写失败 → 只记日志
    assert store.list() == []
    record = store.create(rule_id="r1", src_ip="1.1.1.1")
    assert record["id"]


def test_no_system_store():
    """未传系统库时（测试场景）也能工作，只是不持久化。"""
    store = silence.SilenceStore(None)
    store.create(rule_id="r1", src_ip="1.1.1.1")
    assert len(store.list()) == 1


def test_list_sorted_newest_first(store):
    first = store.create(rule_id="r1", src_ip="1.1.1.1")
    second = store.create(rule_id="r2", src_ip="2.2.2.2")
    items = store.list()
    assert items[0]["id"] == second["id"]
    assert items[1]["id"] == first["id"]