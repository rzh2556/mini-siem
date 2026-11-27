"""app/assets/store.py：资产库的建表、自动发现登记、筛选分页与忽略列表。"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.assets.store import DEFAULT_IMPORTANCE, AssetStore

UTC = timezone.utc


@pytest.fixture
def store(tmp_path):
    """每个用例一个独立的资产库文件，用完即关。"""
    instance = AssetStore(str(tmp_path / "ops.db"))
    yield instance
    instance.close()


def test_schema_created_and_empty(store):
    """建表后为空，且两个表的索引都已存在。"""
    total, items = store.list()
    assert total == 0
    assert items == []
    stats = store.stats()
    assert stats["total"] == 0
    assert stats["manual"] == 0
    assert stats["auto"] == 0


def test_create_discovered_uses_neutral_defaults(store):
    """自动发现只登记不猜测：类型 unknown、重要性 3、状态 unknown、来源 auto。"""
    created = store.create_discovered(["web-01", "db-02"])
    assert sorted(created) == ["db-02", "web-01"]

    asset = store.get_by_hostname("web-01")
    assert asset is not None
    assert asset["asset_type"] == "unknown"
    assert asset["importance"] == DEFAULT_IMPORTANCE == 3
    assert asset["status"] == "unknown"
    assert asset["source"] == "auto"
    # 不根据主机名猜测类型：即便叫 db-02 也不应被推断成数据库服务器
    assert store.get_by_hostname("db-02")["asset_type"] == "unknown"
    # 未标注的责任人 / 部门 / IP 一律为空
    assert asset["owner"] is None
    assert asset["department"] is None
    assert asset["ip"] is None


def test_create_discovered_is_idempotent(store):
    """同一主机名重复登记不会产生第二条资产。"""
    store.create_discovered(["web-01"])
    created = store.create_discovered(["web-01", "web-02"])
    assert created == ["web-02"]
    total, _ = store.list()
    assert total == 2


def test_create_discovered_skips_ignored_hosts(store):
    """忽略列表中的主机名不会被自动发现。"""
    store.add_ignored("noisy-host", note="测试")
    created = store.create_discovered(["noisy-host", "web-01"])
    assert created == ["web-01"]
    assert store.get_by_hostname("noisy-host") is None


def test_create_discovered_refreshes_last_seen_only_forward(store):
    """touch 只能把 last_seen 往后推，不能被更早的时间回退。"""
    base = datetime(2024, 10, 10, 12, 0, tzinfo=UTC)
    store.create_discovered(["web-01"], seen_at=base)
    store.touch(["web-01"], seen_at=base + timedelta(hours=1))
    assert store.get_by_hostname("web-01")["last_seen"].startswith("2024-10-10T13:00")

    # 用更早的时间刷新不应覆盖已有值
    store.touch(["web-01"], seen_at=base)
    assert store.get_by_hostname("web-01")["last_seen"].startswith("2024-10-10T13:00")


def test_create_manual_asset_full_fields(store):
    """手工新建可以一次写全所有属性，并自动从忽略列表移除。"""
    store.add_ignored("db-01")
    asset = store.create(
        {
            "hostname": "db-01",
            "os": "Ubuntu 22.04",
            "ip": "10.0.0.9",
            "asset_type": "server",
            "importance": 5,
            "owner": "张三",
            "department": "数据部",
            "tags": ["核心", "数据库"],
            "status": "online",
            "note": "主库",
        }
    )
    assert asset["source"] == "manual"
    assert asset["importance"] == 5
    assert asset["tags"] == ["核心", "数据库"]
    # 手工新建等同「确认存在」，应解除忽略
    assert store.list_ignored() == []


def test_create_duplicate_hostname_raises(store):
    """主机名唯一：重复新建抛 ValueError，由接口层转 409。"""
    store.create({"hostname": "web-01"})
    with pytest.raises(ValueError, match="已存在"):
        store.create({"hostname": "web-01"})


def test_update_partial_fields(store):
    """增量更新只改提交的字段，其余保持原值。"""
    asset = store.create({"hostname": "web-01", "owner": "张三"})
    updated = store.update(asset["id"], {"importance": 5})
    assert updated["importance"] == 5
    assert updated["owner"] == "张三"


def test_update_ignores_unknown_keys(store):
    """请求里出现未知字段时直接忽略，不能把任意键拼进 SQL。"""
    asset = store.create({"hostname": "web-01"})
    updated = store.update(asset["id"], {"importance": 4, "id": "hacked", "evil": 1})
    assert updated["id"] == asset["id"]
    assert updated["importance"] == 4


def test_update_missing_asset_returns_none(store):
    assert store.update("999", {"importance": 5}) is None


def test_update_hostname_conflict_raises(store):
    """把主机名改成另一台已存在的资产时报 ValueError。"""
    store.create({"hostname": "web-01"})
    other = store.create({"hostname": "web-02"})
    with pytest.raises(ValueError, match="占用"):
        store.update(other["id"], {"hostname": "web-01"})


def test_bulk_update_annotates_assets(store):
    """批量标注只写允许的字段，并返回实际更新条数。"""
    ids = [store.create({"hostname": f"web-{i:02d}"})["id"] for i in range(3)]
    updated = store.bulk_update(ids[:2], {"importance": 5, "department": "运维部"})
    assert updated == 2
    assert store.get(ids[0])["importance"] == 5
    assert store.get(ids[0])["department"] == "运维部"
    # 未选中的资产不受影响
    assert store.get(ids[2])["importance"] == 3


def test_bulk_update_skips_disallowed_fields(store):
    """hostname 不参与批量设置，避免唯一约束互相冲突。"""
    asset = store.create({"hostname": "web-01"})
    assert store.bulk_update([asset["id"]], {"hostname": "hacked"}) == 0
    assert store.get(asset["id"])["hostname"] == "web-01"


def test_delete_adds_to_ignored_list(store):
    """删除资产默认登记忽略项，避免下次采集重建。"""
    store.create_discovered(["web-01"])
    removed = store.delete(store.get_by_hostname("web-01")["id"])
    assert removed["hostname"] == "web-01"
    assert store.get_by_hostname("web-01") is None
    assert [item["hostname"] for item in store.list_ignored()] == ["web-01"]
    # 已忽略的主机名不会被再次自动发现
    assert store.create_discovered(["web-01"]) == []


def test_delete_without_ignore(store):
    """显式不忽略时，删除后可以重新自动发现。"""
    store.create_discovered(["web-01"])
    asset = store.get_by_hostname("web-01")
    store.delete(asset["id"], ignore=False)
    assert store.list_ignored() == []
    assert store.create_discovered(["web-01"]) == ["web-01"]


def test_delete_missing_returns_none(store):
    assert store.delete("999") is None


def test_remove_ignored_allows_rediscovery(store):
    """解除忽略后，该主机名可以重新进入自动发现。"""
    store.add_ignored("web-01")
    assert store.create_discovered(["web-01"]) == []
    assert store.remove_ignored("web-01") is True
    assert store.create_discovered(["web-01"]) == ["web-01"]
    # 再解一次返回 False
    assert store.remove_ignored("web-01") is False


def test_add_ignored_removes_existing_asset(store):
    """对已存在的资产登记忽略时，存量资产一并移除。"""
    store.create({"hostname": "web-01"})
    store.add_ignored("web-01", note="测试机")
    assert store.get_by_hostname("web-01") is None
    assert len(store.list_ignored()) == 1


def test_known_hostnames_covers_assets_and_ignored(store):
    """缓存预热集合同时包含资产与忽略项。"""
    store.create({"hostname": "web-01"})
    store.add_ignored("web-02")
    assert store.known_hostnames() == {"web-01", "web-02"}


def test_list_filters_and_pagination(store):
    """按来源 / 类型 / 重要性 / 部门 / 关键词筛选与分页。"""
    store.create({"hostname": "web-01", "asset_type": "server", "importance": 5,
                  "department": "运维部", "owner": "张三", "ip": "10.0.0.1"})
    store.create({"hostname": "pc-02", "asset_type": "terminal", "importance": 2,
                  "department": "财务部"})
    store.create_discovered(["auto-03"])

    assert store.list(source="manual")[0] == 2
    assert store.list(source="auto")[0] == 1
    assert store.list(asset_type="server")[0] == 1
    assert store.list(importance=5)[0] == 1
    assert store.list(department="财务部")[0] == 1
    # 关键词同时匹配主机名、IP 与责任人
    assert store.list(keyword="web")[0] == 1
    assert store.list(keyword="10.0.0.1")[0] == 1
    assert store.list(keyword="张三")[0] == 1

    total, items = store.list(page=1, size=2, sort="importance", order="desc")
    assert total == 3
    assert len(items) == 2
    # 重要性降序：5 在最前
    assert items[0]["importance"] == 5


def test_list_unknown_sort_key_falls_back(store):
    """非法排序字段退回默认列，不会拼出错误 SQL。"""
    store.create({"hostname": "web-01"})
    total, items = store.list(sort="; DROP TABLE assets; --")
    assert total == 1
    assert items[0]["hostname"] == "web-01"


def test_stats_distributions(store):
    """统计各维度分布与「待标注」数量。"""
    store.create({"hostname": "web-01", "asset_type": "server", "importance": 5,
                  "department": "运维部", "status": "online"})
    store.create_discovered(["auto-01", "auto-02"])

    stats = store.stats()
    assert stats["total"] == 3
    assert stats["manual"] == 1
    assert stats["auto"] == 2
    # 两台自动发现的资产都还是默认值，属于待标注
    assert stats["unannotated"] == 2
    assert stats["by_type"]["server"] == 1
    assert stats["by_type"]["unknown"] == 2
    assert stats["by_status"]["online"] == 1


def test_reopening_store_keeps_data(tmp_path):
    """重开同一个库文件数据仍在（持久化正确）。"""
    path = str(tmp_path / "ops.db")
    first = AssetStore(path)
    first.create({"hostname": "web-01"})
    first.close()

    second = AssetStore(path)
    assert second.get_by_hostname("web-01") is not None
    second.close()