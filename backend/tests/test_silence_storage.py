"""告警静默的存储层与接口回归测试。

重点覆盖一个曾经踩过的坑：`silenced` 是新增字段，如果 SQLite 的 FIELD_MAP 没登记它，
查询会被翻译成 `1=1`（匹配全部），导致「筛选静默告警」返回所有告警——
表面看像是功能没生效，实际是字段映射缺失。
"""
from __future__ import annotations

import pytest

from app.storage.sqlite_client import FIELD_MAP, _alert_row_values, _translate_query


# ---------------- 字段映射 ----------------


def test_silenced_field_mapped():
    """silenced 必须在字段映射表里，否则过滤条件会被吞掉。"""
    assert FIELD_MAP.get("silenced") == "silenced"
    assert FIELD_MAP.get("silence_id") == "silence_id"


def test_term_true_translates_to_int():
    """布尔值要转成 SQLite 能比较的 0/1，直接绑 True 查不到任何行。"""
    where, params = _translate_query({"term": {"silenced": True}})
    assert where == "silenced = ?"
    assert params == [1]


def test_term_false_translates_to_zero():
    where, params = _translate_query({"term": {"silenced": False}})
    assert where == "silenced = ?"
    assert params == [0]


def test_must_not_silenced():
    """默认列表用 must_not 排除静默告警。"""
    where, params = _translate_query(
        {"bool": {"must_not": [{"term": {"silenced": True}}]}}
    )
    assert "silenced" in where
    assert "NOT" in where.upper()
    assert params == [1]


def test_unknown_field_still_degrades():
    """对照：未知字段依然退化为 1=1（这是设计行为，但新增字段必须登记）。"""
    where, _params = _translate_query({"term": {"silenced_unknown_field": True}})
    assert where == "1=1"


# ---------------- 行写入 ----------------


def test_alert_row_values_silenced_true():
    values = _alert_row_values({"silenced": True, "silence_id": "abc"})
    assert values["silenced"] == 1
    assert values["silence_id"] == "abc"


def test_alert_row_values_silenced_default():
    """老告警没有 silenced 字段时写 0，保证索引列非 NULL。"""
    values = _alert_row_values({"rule_id": "r1"})
    assert values["silenced"] == 0
    assert values["silence_id"] is None


def test_alert_row_values_silenced_false_explicit():
    values = _alert_row_values({"silenced": False})
    assert values["silenced"] == 0


# ---------------- 端到端（真实 SQLite） ----------------


@pytest.fixture
def storage(tmp_path):
    from app.storage.sqlite_client import SQLiteStorage

    return SQLiteStorage(str(tmp_path / "siem.db"))


def _alert(doc_id: str, **overrides) -> dict:
    data = {
        "id": doc_id,
        "rule_id": "ssh-root-login-success",
        "rule_name": "root 账号远程登录成功",
        "severity": "medium",
        "status": "open",
        "first_seen": "2026-11-27T02:00:00Z",
        "last_seen": "2026-11-27T02:00:00Z",
        "count": 1,
        "group_key": "src_ip=2.2.2.2",
        "src_ip": "2.2.2.2",
        "host": "web01",
        "silenced": False,
    }
    data.update(overrides)
    return data


def test_migration_adds_columns(tmp_path):
    """老库（无 silenced 列）打开时应自动补列，不能报错。"""
    import sqlite3

    from app.storage.sqlite_client import SQLiteStorage

    path = tmp_path / "old.db"
    conn = sqlite3.connect(path)
    # 造一个缺列的老 alerts 表
    conn.execute(
        "CREATE TABLE alerts (id TEXT PRIMARY KEY, rule_id TEXT, rule_name TEXT,"
        " severity TEXT, status TEXT, first_seen TEXT, first_seen_epoch INTEGER,"
        " last_seen TEXT, last_seen_epoch INTEGER, count INTEGER, group_key TEXT,"
        " src_ip TEXT, dst_ip TEXT, host TEXT, user_name TEXT, description TEXT,"
        " ack_comment TEXT, geo_country TEXT, geo_country_code TEXT, geo_city TEXT,"
        " geo_lat REAL, geo_lon REAL, risk_score REAL, risk_level TEXT,"
        " data TEXT NOT NULL)"
    )
    conn.commit()
    conn.close()

    store = SQLiteStorage(str(path))
    columns = {row["name"] for row in store._conn.execute("PRAGMA table_info(alerts)")}
    assert "silenced" in columns
    assert "silence_id" in columns


def test_filter_silenced_alerts(storage):
    """真实过滤：静默告警与正常告警分开查得到。"""
    import asyncio

    async def run():
        await storage.index_alert(_alert("a1", silenced=True, silence_id="s1"), "a1")
        await storage.index_alert(_alert("a2", silenced=False), "a2")
        normal = await storage.search(
            index=storage.alert_index,
            query={"bool": {"must_not": [{"term": {"silenced": True}}]}},
        )
        silenced = await storage.search(
            index=storage.alert_index, query={"term": {"silenced": True}}
        )
        return normal, silenced

    normal, silenced = asyncio.run(run())
    assert [hit["_id"] for hit in normal["hits"]["hits"]] == ["a2"]
    assert [hit["_id"] for hit in silenced["hits"]["hits"]] == ["a1"]


def test_update_alert_sets_silenced(storage):
    """update_alert 能把告警标记为静默，并能被过滤出来。"""
    import asyncio

    async def run():
        await storage.index_alert(_alert("a1"), "a1")
        await storage.update_alert(
            "a1", {"silenced": True, "silence_id": "s1", "silence_reason": "运维机"}
        )
        doc = await storage.get_doc(storage.alert_index, "a1")
        found = await storage.search(
            index=storage.alert_index, query={"term": {"silence_id": "s1"}}
        )
        return doc, found

    doc, found = asyncio.run(run())
    assert doc["silenced"] is True
    assert doc["silence_reason"] == "运维机"
    assert len(found["hits"]["hits"]) == 1