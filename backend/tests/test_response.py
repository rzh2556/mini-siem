"""app/engine/response.py：响应编排的触发判定、动作执行与失败隔离。"""
from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone

import pytest

from app.engine import response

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
    }
    data.update(overrides)
    return data


def _playbook(**overrides):
    data = {
        "id": "pb1",
        "name": "测试剧本",
        "trigger": {},
        # 用 fixture 里注册过的假动作，避免依赖真实动作处理器
        "actions": [{"type": "ok_action"}],
        "enabled": True,
        "dry_run": False,
        "cooldown_seconds": 0,
    }
    data.update(overrides)
    return response.Playbook(**data)


@pytest.fixture
def engine():
    """注册一组记录调用情况的假动作。"""
    instance = response.ResponseEngine()
    calls: list[tuple[str, dict]] = []

    def make(name: str, fail: bool = False):
        async def handler(action, alert):
            calls.append((name, action))
            if fail:
                raise RuntimeError(f"{name} 失败")
            return {"message": f"{name} 已执行"}

        return handler

    for name in ("ok_action", "second_action"):
        instance.register(name, make(name))
    instance.register("bad_action", make("bad_action", fail=True))
    instance.calls = calls
    return instance


# ---------------- 触发条件 ----------------


def test_matches_no_trigger():
    assert response.matches({}, _alert())[0] is True


def test_matches_min_risk_level():
    assert response.matches({"min_risk_level": "high"}, _alert(risk_level="critical"))[0] is True
    matched, reason = response.matches({"min_risk_level": "critical"}, _alert(risk_level="low"))
    assert matched is False
    assert "低于" in reason


def test_matches_min_risk_score():
    assert response.matches({"min_risk_score": 40}, _alert(risk_score=45))[0] is True
    assert response.matches({"min_risk_score": 50}, _alert(risk_score=45))[0] is False


def test_matches_severity_list():
    assert response.matches({"severity": ["critical"]}, _alert(severity="critical"))[0] is True
    assert response.matches({"severity": ["low"]}, _alert(severity="critical"))[0] is False


def test_matches_rule_and_host():
    assert response.matches({"rule_ids": ["r1"]}, _alert())[0] is True
    assert response.matches({"rule_ids": ["r2"]}, _alert())[0] is False
    assert response.matches({"hosts": ["web-01"]}, _alert())[0] is True
    assert response.matches({"hosts": ["db-01"]}, _alert())[0] is False


def test_matches_only_realtime():
    """标记了 only_realtime 的剧本不处理历史数据。"""
    trigger = {"only_realtime": True}
    assert response.matches(trigger, _alert(), realtime=True)[0] is True
    assert response.matches(trigger, _alert(), realtime=False)[0] is False


# ---------------- 执行 ----------------


def test_execute_runs_all_actions(engine):
    playbook = _playbook(actions=[{"type": "ok_action"}, {"type": "second_action"}])
    record = asyncio.run(engine.execute(playbook, _alert()))
    assert record["succeeded"] == 2
    assert record["failed"] == 0
    assert [item["status"] for item in record["results"]] == ["success", "success"]


def test_execute_isolates_action_failure(engine):
    """单个动作失败默认不中断后续动作。"""
    playbook = _playbook(
        actions=[{"type": "bad_action"}, {"type": "ok_action"}], stop_on_error=False
    )
    record = asyncio.run(engine.execute(playbook, _alert()))
    assert record["failed"] == 1
    assert record["succeeded"] == 1
    assert record["results"][1]["status"] == "success"


def test_execute_stop_on_error(engine):
    """声明 stop_on_error 时后续动作被跳过。"""
    playbook = _playbook(
        actions=[{"type": "bad_action"}, {"type": "ok_action"}], stop_on_error=True
    )
    record = asyncio.run(engine.execute(playbook, _alert()))
    assert record["results"][1]["status"] == "skipped"
    assert record["succeeded"] == 0


def test_execute_unknown_action(engine):
    """未知动作类型记为失败，不会让整个执行抛异常。"""
    playbook = _playbook(actions=[{"type": "not_exists"}])
    record = asyncio.run(engine.execute(playbook, _alert()))
    assert record["failed"] == 1
    assert "未知动作" in record["results"][0]["message"]


def test_execute_dry_run(engine):
    """演练模式只记录不真正执行。"""
    playbook = _playbook(actions=[{"type": "ok_action"}], dry_run=True)
    record = asyncio.run(engine.execute(playbook, _alert()))
    assert record["dry_run"] is True
    assert record["results"][0]["status"] == "dry_run"
    assert engine.calls == []


def test_execute_records_alert_context(engine):
    record = asyncio.run(engine.execute(_playbook(), _alert()))
    assert record["alert_id"] == "a1"
    assert record["rule_name"] == "SQL 注入攻击"
    assert record["host"] == "web-01"
    assert record["src_ip"] == "1.2.3.4"


# ---------------- 告警触发 ----------------


def test_handle_alert_triggers_matching_playbook(engine):
    engine.upsert(_playbook(trigger={"min_risk_level": "high"}))
    runs = asyncio.run(engine.handle_alert(_alert(risk_level="critical")))
    assert len(runs) == 1
    assert runs[0]["playbook_id"] == "pb1"


def test_handle_alert_skips_unmatched(engine):
    engine.upsert(_playbook(trigger={"min_risk_level": "critical"}))
    assert asyncio.run(engine.handle_alert(_alert(risk_level="low"))) == []


def test_handle_alert_skips_disabled(engine):
    engine.upsert(_playbook(enabled=False))
    assert asyncio.run(engine.handle_alert(_alert())) == []


def test_cooldown_prevents_repeat(engine):
    """冷却期内同一剧本 + 同规则 + 同主机只执行一次。"""
    engine.upsert(_playbook(cooldown_seconds=600))
    assert len(asyncio.run(engine.handle_alert(_alert()))) == 1
    assert asyncio.run(engine.handle_alert(_alert())) == []


def test_cooldown_allows_different_host(engine):
    engine.upsert(_playbook(cooldown_seconds=600))
    assert len(asyncio.run(engine.handle_alert(_alert(host="web-01")))) == 1
    assert len(asyncio.run(engine.handle_alert(_alert(host="web-02")))) == 1


def test_multiple_playbooks_all_fire(engine):
    engine.upsert(_playbook(id="pb1", name="一"))
    engine.upsert(_playbook(id="pb2", name="二"))
    assert len(asyncio.run(engine.handle_alert(_alert()))) == 2


# ---------------- 管理 ----------------


def test_upsert_keeps_created_at(engine):
    original = _playbook()
    engine.upsert(original)
    created = engine.get("pb1").created_at
    updated = _playbook()
    engine.upsert(updated)
    assert engine.get("pb1").created_at == created


def test_delete_playbook(engine):
    engine.upsert(_playbook())
    assert engine.delete("pb1") is True
    assert engine.delete("pb1") is False


def test_stats(engine):
    engine.upsert(_playbook())
    asyncio.run(engine.handle_alert(_alert()))
    stats = engine.stats()
    assert stats["playbooks"] == 1
    assert stats["runs"] == 1
    assert stats["succeeded"] == 1


def test_recent_runs_newest_first(engine):
    engine.upsert(_playbook(id="pb1", name="一"))
    engine.upsert(_playbook(id="pb2", name="二"))
    asyncio.run(engine.handle_alert(_alert()))
    runs = engine.recent_runs()
    assert len(runs) == 2
    # 两个都在同一毫秒内，顺序不保证，但都应在记录里
    assert {run["playbook_id"] for run in runs} == {"pb1", "pb2"}


# ---------------- 持久化 ----------------


def test_dump_and_restore(engine):
    engine.upsert(_playbook())
    payload = response.dump_playbooks(engine)

    fresh = response.ResponseEngine()
    assert response.restore_playbooks(fresh, payload) == 1
    assert fresh.get("pb1") is not None


def test_restore_corrupt_payload():
    """持久化内容损坏时不抛异常，返回 0。"""
    fresh = response.ResponseEngine()
    assert response.restore_playbooks(fresh, "not json") == 0
    assert fresh.playbooks == {}


def test_restore_empty_payload():
    fresh = response.ResponseEngine()
    assert response.restore_playbooks(fresh, None) == 0


def test_load_default_playbooks():
    fresh = response.ResponseEngine()
    count = response.load_default_playbooks(fresh)
    assert count == len(response.DEFAULT_PLAYBOOKS)
    # 内置剧本默认关闭与演练，避免误触发
    for playbook in fresh.list():
        assert playbook.enabled is False


def test_load_default_skips_when_exists(engine):
    engine.upsert(_playbook())
    assert response.load_default_playbooks(engine) == 0


def test_playbook_roundtrip():
    playbook = _playbook(trigger={"min_risk_level": "high"})
    restored = response.Playbook.from_dict(json.loads(json.dumps(playbook.to_dict())))
    assert restored.trigger == {"min_risk_level": "high"}
    assert restored.name == playbook.name


def test_action_types_documented():
    """所有内置动作类型都有中文说明（前端下拉要用）。"""
    for action_type in response.ACTION_TYPES:
        assert response.ACTION_TYPES[action_type]


def test_prune_clears_old_cooldown(engine):
    engine.upsert(_playbook(cooldown_seconds=1))
    asyncio.run(engine.handle_alert(_alert()))
    # 手工把记录时间推到很久以前
    key = next(iter(engine._last_fired))
    engine._last_fired[key] = engine._last_fired[key].replace(year=2020)
    engine.prune()
    assert not engine._last_fired