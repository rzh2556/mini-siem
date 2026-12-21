"""app/intel/store.py：IOC 库、TTL、内存索引与匹配。"""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from app.assets.store import AssetStore
from app.intel.store import IntelError, IntelStore


@pytest.fixture
def store(tmp_path):
    assets = AssetStore(str(tmp_path / "ops.db"))
    yield IntelStore(assets.connection, assets.lock)
    assets.close()


def _event(**overrides):
    """构造一个最小事件对象（只要有匹配用到的属性即可）。"""
    data = {"src_ip": None, "dst_ip": None, "url": None, "user_agent": None}
    data.update(overrides)
    return SimpleNamespace(**data)


def test_add_and_match_ip(store):
    """IP 类 IOC 能匹配到源/目的 IP。"""
    store.add("ip", "203.0.113.9", threat="botnet")
    hit = store.match(_event(src_ip="203.0.113.9"))
    assert hit is not None
    assert hit["threat"] == "botnet"
    assert hit["weight"] > 1.0
    # 未登记的 IP 不命中
    assert store.match(_event(src_ip="8.8.8.8")) is None


def test_match_dst_ip_and_url(store):
    """目的 IP 与 URL 同样参与匹配。"""
    store.add("ip", "10.1.2.3", threat="c2")
    store.add("url", "http://evil.example.com/shell.php", threat="malware")
    assert store.match(_event(dst_ip="10.1.2.3"))["threat"] == "c2"
    assert store.match(_event(url="http://evil.example.com/shell.php"))["threat"] == "malware"


def test_match_is_exact_not_substring(store):
    """URL 用精确匹配，避免子串导致的误报。"""
    store.add("url", "http://evil.example.com/path", threat="malware")
    assert store.match(_event(url="http://evil.example.com/path")) is not None
    assert store.match(_event(url="http://evil.example.com/path/extra")) is None


def test_ioc_without_ttl_never_expires(store):
    store.add("ip", "1.2.3.4")
    assert store.match(_event(src_ip="1.2.3.4")) is not None


def test_expired_ioc_not_matched(store):
    """过期的 IOC 不再命中。"""
    row = store.add("ip", "5.6.7.8", ttl_days=1)
    # 手工把过期时间改到过去
    store._conn.execute("UPDATE iocs SET expires_at = ? WHERE id = ?", ("2000-01-01T00:00:00Z", row["id"]))
    store._conn.commit()
    store.refresh(force=True)
    assert store.match(_event(src_ip="5.6.7.8")) is None


def test_add_updates_existing(store):
    """同类型同值重复添加视为更新，不会产生两条。"""
    store.add("ip", "9.9.9.9", threat="scanner")
    store.add("ip", "9.9.9.9", threat="malware")
    total, items = store.list()
    assert total == 1
    assert items[0]["threat"] == "malware"


def test_invalid_type_and_threat_rejected(store):
    with pytest.raises(IntelError, match="IOC 类型"):
        store.add("email", "a@b.c")
    with pytest.raises(IntelError, match="威胁类型"):
        store.add("ip", "1.1.1.1", threat="nope")
    with pytest.raises(IntelError, match="不能为空"):
        store.add("ip", "  ")


def test_bulk_import_counts(store):
    """批量导入返回新增 / 更新 / 跳过条数。"""
    store.add("ip", "1.1.1.1")
    result = store.bulk_import(
        [
            {"ioc_type": "ip", "value": "1.1.1.1"},          # 已存在 -> updated
            {"ioc_type": "ip", "value": "2.2.2.2"},          # 新增
            {"ioc_type": "bad", "value": "x"},               # 非法 -> skipped
        ]
    )
    assert result == {"imported": 1, "updated": 1, "skipped": 1}


def test_record_hit_increments(store):
    """命中计数与最近命中时间会被记录。"""
    store.add("ip", "1.2.3.4")
    store.record_hit("ip", "1.2.3.4")
    total, items = store.list()
    assert items[0]["hits"] == 1
    assert items[0]["last_hit"] is not None


def test_stats(store):
    store.add("ip", "1.1.1.1", threat="botnet")
    store.add("domain", "evil.com", threat="malware")
    stats = store.stats()
    assert stats["total"] == 2
    assert stats["active"] == 2
    assert stats["expired"] == 0
    assert stats["by_type"]["ip"] == 1


def test_delete_refreshes_index(store):
    """删除后内存索引同步失效。"""
    row = store.add("ip", "7.7.7.7")
    assert store.match(_event(src_ip="7.7.7.7")) is not None
    assert store.delete(row["id"]) is True
    assert store.match(_event(src_ip="7.7.7.7")) is None


def test_list_filters(store):
    store.add("ip", "1.1.1.1", threat="botnet")
    store.add("domain", "evil.com", threat="malware")
    assert store.list(ioc_type="ip")[0] == 1
    assert store.list(threat="malware")[0] == 1
    assert store.list(keyword="evil")[0] == 1


def test_empty_index_returns_none(store):
    """没有任何 IOC 时匹配直接返回 None，不应报错。"""
    assert store.match(_event(src_ip="1.1.1.1")) is None


def test_match_domain_from_url_and_raw(store):
    """域名 IOC：URL 主机名与日志原文里提取的域名都能命中。"""
    store.add("domain", "evil.example.com", threat="c2")
    assert store.match(_event(url="http://evil.example.com/x"))["threat"] == "c2"
    assert store.match(_event(message="dns query evil.example.com A"))["threat"] == "c2"
    assert store.match(_event(message="good.example.com")) is None


def test_match_hash_in_raw(store):
    """哈希 IOC：日志原文里出现完整哈希（32~64 位十六进制）才能命中。"""
    digest = "a" * 64
    store.add("hash", digest, threat="malware")
    assert store.match(_event(raw=f"sha256={digest} file.exe"))["threat"] == "malware"
    assert store.match(_event(raw="b" * 64)) is None


def test_expired_ioc_dropped_by_ttl_refresh(store):
    """不再显式 refresh 时，匹配前的节流刷新也能把过期 IOC 清出内存索引。"""
    row = store.add("ip", "5.6.7.8", ttl_days=1)
    store._conn.execute(
        "UPDATE iocs SET expires_at = ? WHERE id = ?", ("2000-01-01T00:00:00Z", row["id"])
    )
    store._conn.commit()
    store._loaded_at = None  # 强制 refresh 视为已过 60 秒节流窗口
    assert store.match(_event(src_ip="5.6.7.8")) is None