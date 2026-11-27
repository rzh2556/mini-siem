"""app/assets/discovery.py：资产自动发现的内存缓存、开关与失败隔离。"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone

import pytest

from app.assets.discovery import IGNORED_HOSTNAMES, AssetDiscovery
from app.assets.store import AssetStore

UTC = timezone.utc


@pytest.fixture
def store(tmp_path):
    instance = AssetStore(str(tmp_path / "ops.db"))
    yield instance
    instance.close()


@pytest.fixture
def discovery(store):
    return AssetDiscovery(store)


def test_observe_creates_new_hosts(store, discovery):
    """首次出现的 host 会被登记为资产，且只登记不猜测。"""
    created = asyncio.run(discovery.observe(["web-01", "db-02"]))
    assert sorted(created) == ["db-02", "web-01"]
    asset = store.get_by_hostname("web-01")
    assert asset["source"] == "auto"
    assert asset["asset_type"] == "unknown"
    assert asset["importance"] == 3
    assert asset["status"] == "unknown"


def test_observe_skips_known_hosts(store, discovery):
    """已知 host 走内存判断，不会重复查库或建资产。"""
    asyncio.run(discovery.observe(["web-01"]))
    assert asyncio.run(discovery.observe(["web-01"])) == []
    total, _ = store.list()
    assert total == 1


def test_observe_dedupes_within_one_batch(discovery):
    """同一批里重复出现的 host 只登记一次。"""
    created = asyncio.run(discovery.observe(["web-01", "web-01", "web-01"]))
    assert created == ["web-01"]


def test_observe_skips_placeholder_hostnames(store, discovery):
    """unknown / localhost / 空串等采集方兜底值不算资产。"""
    created = asyncio.run(discovery.observe(["", "unknown", "localhost", "UNKNOWN", "-"]))
    assert created == []
    assert store.list()[0] == 0
    assert IGNORED_HOSTNAMES == {"", "unknown", "localhost", "-"}


def test_observe_skips_ignored_hostnames(store, discovery):
    """已被登记为忽略的 host 不会被自动发现。"""
    store.add_ignored("noisy")
    discovery.reload()
    assert asyncio.run(discovery.observe(["noisy"])) == []
    assert store.get_by_hostname("noisy") is None


def test_disabled_discovery_does_nothing(store):
    """开关关闭时完全不登记，也不写库。"""
    instance = AssetDiscovery(store, enabled=False)
    assert asyncio.run(instance.observe(["web-01"])) == []
    assert store.list()[0] == 0


def test_set_enabled_toggles_hot(store, discovery):
    """运行时切换开关立即生效（后台保存设置走这条路径）。"""
    discovery.set_enabled(False)
    assert asyncio.run(discovery.observe(["web-01"])) == []
    discovery.set_enabled(True)
    assert asyncio.run(discovery.observe(["web-01"])) == ["web-01"]
    assert discovery.enabled is True


def test_observe_failure_is_isolated(store, discovery, monkeypatch):
    """落库失败时只返回空列表，不向上抛异常（不能影响日志入库）。"""

    def boom(*args, **kwargs):
        raise RuntimeError("数据库炸了")

    monkeypatch.setattr(store, "create_discovered", boom)
    assert asyncio.run(discovery.observe(["web-01"])) == []


def test_warmup_failure_degrades_gracefully(tmp_path, monkeypatch):
    """缓存预热失败时，自动发现静默跳过而不是让服务启动失败。"""
    instance = AssetStore(str(tmp_path / "ops.db"))
    monkeypatch.setattr(
        type(instance), "known_hostnames", lambda self: (_ for _ in ()).throw(RuntimeError("坏库"))
    )
    discovery = AssetDiscovery(instance)
    assert discovery.stats()["error"] is not None
    assert asyncio.run(discovery.observe(["web-01"])) == []
    instance.close()


def test_refresh_and_forget_hostname(store, discovery):
    """手工新建后标记已知，解除忽略后移出缓存以便重新发现。"""
    discovery.refresh_hostname("manual-01")
    assert asyncio.run(discovery.observe(["manual-01"])) == []

    # 模拟「忽略 → 解除忽略」：移出缓存后能重新发现
    store.add_ignored("manual-01")
    discovery.reload()
    assert asyncio.run(discovery.observe(["manual-01"])) == []
    store.remove_ignored("manual-01")
    discovery.forget_hostname("manual-01")
    assert asyncio.run(discovery.observe(["manual-01"])) == ["manual-01"]


def test_stats_reports_runtime_state(discovery):
    """stats 暴露开关与缓存规模，便于排查「为什么没有自动发现」。"""
    asyncio.run(discovery.observe(["web-01"]))
    stats = discovery.stats()
    assert stats["enabled"] is True
    assert stats["known_hostnames"] == 1
    assert stats["error"] is None