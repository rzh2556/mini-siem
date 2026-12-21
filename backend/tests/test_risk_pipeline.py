"""风险分在告警聚合链路中的落库与更新（aggregator + sqlite 存储）。"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone

import pytest

from app.assets.store import AssetStore
from app.engine.aggregator import AlertAggregator
from app.engine.risk import RiskParams
from app.models.schemas import AlertSample, Rule
from app.storage.sqlite_client import SQLiteStorage

UTC = timezone.utc


@pytest.fixture
def storage(tmp_path):
    instance = SQLiteStorage(str(tmp_path / "siem.db"))
    yield instance
    asyncio.run(instance.close())


@pytest.fixture
def asset_store(tmp_path):
    instance = AssetStore(str(tmp_path / "ops.db"))
    yield instance
    instance.close()


def _params() -> RiskParams:
    class _Settings:
        risk_half_life_hours = 24.0
        risk_severity_weights = {}
        risk_importance_weights = {}

    return RiskParams.from_settings(_Settings())


def _aggregator(asset_store=None) -> AlertAggregator:
    return AlertAggregator(
        cooldown=300,
        whitelist=set(),
        ignore_internal=False,
        min_severity="low",
        risk_params=_params(),
        asset_lookup=asset_store,
    )


def _sample() -> AlertSample:
    """用当前时间构造样本，避免时间衰减把风险分压到 0。"""
    return AlertSample(timestamp=datetime.now(UTC), host="web-01", src_ip="8.8.8.8", raw="x")


def _open(aggregator, storage, rule, host="web-01", group_key="src_ip=8.8.8.8"):
    return asyncio.run(
        aggregator.open_or_update(
            storage=storage,
            rule=rule,
            group_key=group_key,
            fields={"src_ip": "8.8.8.8", "host": host},
            description="测试告警",
            sample=_sample(),
            timestamp=datetime.now(UTC),
            geo=None,
        )
    )


def test_new_alert_persists_risk_score(storage):
    """新建告警时计算并落库风险分。"""
    aggregator = _aggregator()
    rule = Rule(id="r1", name="r1", severity="critical")
    alert_id, is_new = _open(aggregator, storage, rule)
    assert is_new

    doc = asyncio.run(storage.get_doc(storage.alert_index, alert_id))
    assert doc["risk_score"] > 0
    assert doc["risk_level"] in {"low", "medium", "high", "critical"}
    # 未登记资产，重要性记为 0
    assert doc["asset_importance"] == 0


def test_asset_importance_raises_risk(storage, asset_store):
    """资产重要性写入告警，并让风险分更高。"""
    asset_store.create({"hostname": "web-01", "importance": 5})
    aggregator = _aggregator(asset_store)
    alert_id, _ = _open(aggregator, storage, Rule(id="r1", name="r1", severity="high"))
    doc = asyncio.run(storage.get_doc(storage.alert_index, alert_id))
    assert doc["asset_importance"] == 5

    # 与「未登记资产」的同类告警相比，分数应更高
    other = _aggregator()
    other_id, _ = asyncio.run(
        other.open_or_update(
            storage=storage,
            rule=Rule(id="r2", name="r2", severity="high"),
            group_key="src_ip=1.1.1.1",
            fields={"src_ip": "1.1.1.1", "host": "unknown-host"},
            description="对照",
            sample=_sample(),
            timestamp=datetime.now(UTC),
            geo=None,
        )
    )
    baseline = asyncio.run(storage.get_doc(storage.alert_index, other_id))
    assert doc["risk_score"] > baseline["risk_score"]


def test_alert_merge_increases_risk(storage):
    """同一分组反复命中会合并，风险分随次数上升。"""
    aggregator = _aggregator()
    rule = Rule(id="r1", name="r1", severity="high")
    alert_id, _ = _open(aggregator, storage, rule)
    first = asyncio.run(storage.get_doc(storage.alert_index, alert_id))["risk_score"]

    for _ in range(6):
        _open(aggregator, storage, rule)

    doc = asyncio.run(storage.get_doc(storage.alert_index, alert_id))
    assert doc["count"] == 7
    assert doc["risk_score"] > first


def test_asset_lookup_failure_falls_back(storage):
    """资产查询抛异常时按未登记处理，不能影响告警落库。"""

    class Broken:
        def importance_of(self, hostname):
            raise RuntimeError("资产库炸了")

    aggregator = _aggregator(Broken())
    alert_id, is_new = _open(aggregator, storage, Rule(id="r1", name="r1", severity="high"))
    assert is_new
    doc = asyncio.run(storage.get_doc(storage.alert_index, alert_id))
    assert doc["asset_importance"] == 0
    assert doc["risk_score"] > 0


def test_risk_sorting_in_storage(storage):
    """能按 risk_score 排序（索引与 FIELD_MAP 生效）。"""
    aggregator = _aggregator()
    _open(aggregator, storage, Rule(id="low-rule", name="low-rule", severity="low"),
          group_key="src_ip=1.1.1.1")
    _open(aggregator, storage, Rule(id="crit-rule", name="crit-rule", severity="critical"),
          group_key="src_ip=2.2.2.2")

    resp = asyncio.run(
        storage.search(
            index=storage.alert_index,
            query=None,
            sort=[{"risk_score": {"order": "desc"}}],
        )
    )
    scores = [hit["_source"]["risk_score"] for hit in resp["hits"]["hits"]]
    assert scores == sorted(scores, reverse=True)
    assert resp["hits"]["hits"][0]["_source"]["rule_id"] == "crit-rule"


def test_intel_hit_saved_and_weight_kept_after_merge(storage):
    """情报命中要落进告警文档；合并重算风险分时不能把情报加成弄丢。"""
    aggregator = _aggregator()
    rule = Rule(id="intel-rule", name="intel-rule", severity="high")
    intel = {"ioc_type": "ip", "value": "8.8.8.8", "threat": "c2", "weight": 1.6}
    kwargs = dict(
        storage=storage,
        rule=rule,
        description="情报命中",
        sample=_sample(),
        timestamp=datetime.now(UTC),
        geo=None,
    )
    hit_id, _ = asyncio.run(
        aggregator.open_or_update(
            group_key="src_ip=8.8.8.8",
            fields={"src_ip": "8.8.8.8", "host": "web-01"},
            intel_weight=1.6,
            intel=intel,
            **kwargs,
        )
    )
    doc = asyncio.run(storage.get_doc(storage.alert_index, hit_id))
    assert doc["intel_hits"][0]["value"] == "8.8.8.8"
    assert doc["intel_hits"][0]["weight"] == 1.6

    # 对照组：同样的规则与次数，但没命中情报
    control_id, _ = asyncio.run(
        aggregator.open_or_update(
            group_key="src_ip=9.9.9.9",
            fields={"src_ip": "9.9.9.9", "host": "web-01"},
            **kwargs,
        )
    )
    # 两边各再合并 3 次；带情报的这次后续事件本身不再命中情报
    for _ in range(3):
        asyncio.run(
            aggregator.open_or_update(
                group_key="src_ip=8.8.8.8",
                fields={"src_ip": "8.8.8.8", "host": "web-01"},
                intel_weight=1.0,
                **kwargs,
            )
        )
        asyncio.run(
            aggregator.open_or_update(
                group_key="src_ip=9.9.9.9",
                fields={"src_ip": "9.9.9.9", "host": "web-01"},
                **kwargs,
            )
        )

    hit_doc = asyncio.run(storage.get_doc(storage.alert_index, hit_id))
    control_doc = asyncio.run(storage.get_doc(storage.alert_index, control_id))
    assert hit_doc["count"] == control_doc["count"] == 4
    assert hit_doc["risk_score"] > control_doc["risk_score"]
    assert hit_doc["risk_score"] == pytest.approx(control_doc["risk_score"] * 1.6, rel=0.02)


def test_migration_adds_risk_columns(tmp_path):
    """老库（无 risk_score 列）启动时会自动补列并建索引。"""
    import sqlite3

    path = tmp_path / "old.db"
    conn = sqlite3.connect(str(path))
    conn.executescript(
        """
        CREATE TABLE alerts (
            id TEXT PRIMARY KEY,
            rule_id TEXT, rule_name TEXT, severity TEXT, status TEXT,
            first_seen TEXT, first_seen_epoch INTEGER, last_seen TEXT, last_seen_epoch INTEGER,
            count INTEGER DEFAULT 1, group_key TEXT,
            src_ip TEXT, dst_ip TEXT, host TEXT, user_name TEXT,
            description TEXT, ack_comment TEXT,
            geo_country TEXT, geo_country_code TEXT, geo_city TEXT, geo_lat REAL, geo_lon REAL,
            data TEXT NOT NULL
        );
        INSERT INTO alerts (id, rule_id, rule_name, severity, status, data)
        VALUES ('a1', 'r', 'n', 'high', 'open', '{"rule_id":"r","count":1}');
        """
    )
    conn.commit()
    conn.close()

    storage = SQLiteStorage(str(path))
    try:
        # 老告警的文档里本来就没有 risk_score：不凭空补字段，只在 SQL 列上兜底为 0，
        # 这样按 risk_score 排序时不会因为 NULL 出现空洞。
        doc = asyncio.run(storage.get_doc(storage.alert_index, "a1"))
        assert "risk_score" not in doc
        column_value = storage._conn.execute(
            "SELECT risk_score FROM alerts WHERE id = 'a1'"
        ).fetchone()[0]
        assert column_value == 0

        columns = {
            row[1] for row in storage._conn.execute("PRAGMA table_info(alerts)").fetchall()
        }
        assert {"risk_score", "risk_level"} <= columns
        # 迁移后新告警能正常写入风险分
        aggregator = _aggregator()
        new_id, _ = _open(aggregator, storage, Rule(id="r", name="r", severity="high"))
        assert asyncio.run(storage.get_doc(storage.alert_index, new_id))["risk_score"] > 0
    finally:
        asyncio.run(storage.close())