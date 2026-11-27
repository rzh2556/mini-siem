"""app/tickets/store.py：工单创建、状态流转、SLA 与处置记录。"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.assets.store import AssetStore
from app.tickets.store import SLA_HOURS, TicketError, TicketStore

UTC = timezone.utc


@pytest.fixture
def store(tmp_path):
    """工单与资产共用同一个 ops.db 连接。"""
    assets = AssetStore(str(tmp_path / "ops.db"))
    yield TicketStore(assets.connection, assets.lock)
    assets.close()


def test_create_ticket_defaults(store):
    """新建工单：默认待处理，按等级推断优先级并计算 SLA。"""
    ticket = store.create(title="SQL 注入", alert_id="a1", host="web-01", severity="high")
    assert ticket["status"] == "open"
    assert ticket["priority"] == "high"
    assert ticket["sla_deadline"] is not None
    # 附带创建记录
    assert len(ticket["comments"]) == 1
    assert ticket["comments"][0]["action"] == "create"


def test_priority_inferred_from_risk_score(store):
    """风险分优先于等级决定优先级。"""
    assert store.create(title="t", severity="low", risk_score=50)["priority"] == "critical"
    assert store.create(title="t2", severity="critical", risk_score=9)["priority"] == "medium"


def test_sla_deadline_matches_priority(store):
    """SLA 期限按优先级时长计算。"""
    ticket = store.create(title="t", priority="critical")
    deadline = datetime.fromisoformat(ticket["sla_deadline"])
    expected = datetime.now(UTC) + timedelta(hours=SLA_HOURS["critical"])
    assert abs((deadline - expected).total_seconds()) < 60


def test_create_requires_title(store):
    with pytest.raises(TicketError, match="标题"):
        store.create(title="   ")


def test_one_open_ticket_per_alert(store):
    """同一告警只允许一个未关闭工单，关闭后可以重新开单。"""
    ticket = store.create(title="t", alert_id="a1")
    with pytest.raises(TicketError, match="未关闭的工单"):
        store.create(title="t2", alert_id="a1")

    store.update(int(ticket["id"]), status="closed")
    assert store.create(title="t3", alert_id="a1")["status"] == "open"


def test_status_transitions(store):
    """状态机：open → in_progress → review → closed。"""
    ticket = store.create(title="t")
    tid = int(ticket["id"])
    assert store.update(tid, status="in_progress")["status"] == "in_progress"
    assert store.update(tid, status="review")["status"] == "review"
    closed = store.update(tid, status="closed")
    assert closed["status"] == "closed"
    assert closed["closed_at"] is not None


def test_invalid_transition_rejected(store):
    """已关闭的工单不能回退。"""
    tid = int(store.create(title="t")["id"])
    store.update(tid, status="closed")
    with pytest.raises(TicketError, match="不能从"):
        store.update(tid, status="in_progress")


def test_invalid_status_rejected(store):
    tid = int(store.create(title="t")["id"])
    with pytest.raises(TicketError, match="状态非法"):
        store.update(tid, status="done")


def test_assign_and_reassign(store):
    """指派与重新指派都会记录处理人。"""
    tid = int(store.create(title="t")["id"])
    assert store.update(tid, assignee="张三")["assignee"] == "张三"
    assert store.update(tid, assignee="李四")["assignee"] == "李四"


def test_status_change_appends_comment(store):
    """状态流转自动留痕。"""
    tid = int(store.create(title="t")["id"])
    ticket = store.update(tid, status="in_progress", comment="开始排查", operator="张三")
    actions = [c["action"] for c in ticket["comments"]]
    assert "status" in actions
    assert "comment" in actions


def test_add_comment(store):
    tid = int(store.create(title="t")["id"])
    ticket = store.add_comment(tid, "已定位到攻击源", author="张三")
    assert ticket["comments"][-1]["content"] == "已定位到攻击源"
    assert ticket["comments"][-1]["author"] == "张三"


def test_add_empty_comment_rejected(store):
    tid = int(store.create(title="t")["id"])
    with pytest.raises(TicketError, match="不能为空"):
        store.add_comment(tid, "   ")


def test_update_missing_ticket(store):
    with pytest.raises(TicketError, match="不存在"):
        store.update(999, status="closed")


def test_resolution_recorded(store):
    tid = int(store.create(title="t")["id"])
    ticket = store.update(tid, status="closed", resolution="已封禁攻击 IP")
    assert ticket["resolution"] == "已封禁攻击 IP"


def test_list_filters(store):
    """按状态 / 优先级 / 处理人 / 关键词筛选。"""
    store.create(title="SQL 注入", host="web-01", priority="high", assignee="张三")
    store.create(title="暴力破解", host="db-02", priority="low")
    closed = store.create(title="扫描", priority="medium")
    store.update(int(closed["id"]), status="closed")

    assert store.list()[0] == 3
    assert store.list(status="open")[0] == 2
    assert store.list(priority="high")[0] == 1
    assert store.list(assignee="张三")[0] == 1
    assert store.list(keyword="web-01")[0] == 1


def test_overdue_detection(store):
    """SLA 过期的未关闭工单会被标记超期。"""
    ticket = store.create(title="t", priority="low")
    tid = int(ticket["id"])
    # 手工把 SLA 期限改到过去
    store._conn.execute(
        "UPDATE tickets SET sla_deadline = ? WHERE id = ?",
        ((datetime.now(UTC) - timedelta(hours=1)).isoformat(), tid),
    )
    store._conn.commit()

    assert store.get(tid)["overdue"] is True
    assert store.list(overdue_only=True)[0] == 1
    # 关闭后不再算超期
    store.update(tid, status="closed")
    assert store.get(tid)["overdue"] is False


def test_stats(store):
    """统计各状态数量、超期数与处理人分布。"""
    store.create(title="a", assignee="张三")
    store.create(title="b", assignee="张三")
    closed = store.create(title="c")
    store.update(int(closed["id"]), status="closed")

    stats = store.stats()
    assert stats["total"] == 3
    assert stats["by_status"]["open"] == 2
    assert stats["by_status"]["closed"] == 1
    # 只统计未关闭工单的处理人分布
    assert stats["by_assignee"]["张三"] == 2


def test_find_by_alert(store):
    """按告警查未关闭工单。"""
    assert store.find_by_alert("a1") is None
    ticket = store.create(title="t", alert_id="a1")
    assert store.find_by_alert("a1")["id"] == ticket["id"]
    store.update(int(ticket["id"]), status="closed")
    assert store.find_by_alert("a1") is None


def test_delete_removes_comments(store):
    """删除工单时连同处置记录一起清理。"""
    tid = int(store.create(title="t")["id"])
    assert store.delete(tid) is True
    assert store.get(tid) is None
    assert store.delete(tid) is False