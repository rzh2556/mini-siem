"""工单协同处置：告警转工单、流转、SLA 与处置记录。

工单是「响应」环的载体：告警只说明发生了什么，工单才回答「谁在处理、处理到哪一步」。
状态机：open（待处理）→ in_progress（处理中）→ review（待复核）→ closed（已关闭），
任意非关闭状态都可以再次进入 in_progress，关闭后不可回退（需要重新开单）。
"""
from __future__ import annotations

import logging
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from typing import Any

logger = logging.getLogger(__name__)

# 工单状态与允许的迁移目标
TICKET_STATUSES = ("open", "in_progress", "review", "closed")
ALLOWED_TRANSITIONS: dict[str, tuple[str, ...]] = {
    "open": ("in_progress", "review", "closed"),
    "in_progress": ("review", "closed"),
    "review": ("in_progress", "closed"),
    "closed": (),  # 已关闭不可回退
}

# 优先级 -> SLA 时长（小时）；0 表示不设时限
SLA_HOURS: dict[str, int] = {"critical": 4, "high": 8, "medium": 24, "low": 72}
PRIORITIES = ("critical", "high", "medium", "low")

# 可由告警风险等级自动推出的优先级
PRIORITY_BY_RISK: dict[str, str] = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
}


def now_iso() -> str:
    """统一的 ISO8601 UTC 时间字符串。"""
    return datetime.now(timezone.utc).isoformat()


class TicketError(ValueError):
    """工单业务错误（由接口层转成 4xx）。"""


class TicketStore:
    """工单库访问层。

    与资产库共用同一个 ``ops.db`` 文件与同一个连接（由 ``AssetStore`` 提供），
    这样建表、WAL、加锁策略只有一份来源；本类只负责工单业务逻辑。
    """

    def __init__(self, conn: sqlite3.Connection, lock: threading.RLock) -> None:
        """复用外部传入的连接与锁。"""
        self._conn = conn
        self._lock = lock

    # ---------------- 创建 ----------------

    def create(
        self,
        title: str,
        description: str | None = None,
        alert_id: str | None = None,
        host: str | None = None,
        src_ip: str | None = None,
        severity: str | None = None,
        risk_score: float = 0.0,
        priority: str | None = None,
        assignee: str | None = None,
        creator: str | None = None,
    ) -> dict[str, Any]:
        """新建工单；未指定优先级时按风险分/等级推断，并自动计算 SLA 期限。"""
        title = (title or "").strip()
        if not title:
            raise TicketError("工单标题不能为空")
        priority = priority or _infer_priority(severity, risk_score)
        if priority not in PRIORITIES:
            raise TicketError(f"优先级非法：{priority}")
        stamp = now_iso()
        hours = SLA_HOURS.get(priority, 24)
        deadline = (
            (datetime.now(timezone.utc) + timedelta(hours=hours)).isoformat() if hours else None
        )
        with self._lock:
            # 同一告警只允许有一张未关闭的工单，避免重复开单
            if alert_id:
                existing = self._conn.execute(
                    "SELECT id FROM tickets WHERE alert_id = ? AND status != 'closed'",
                    (alert_id,),
                ).fetchone()
                if existing:
                    raise TicketError(f"该告警已有未关闭的工单 #{existing['id']}")
            cursor = self._conn.execute(
                "INSERT INTO tickets (alert_id, title, description, host, src_ip, severity, "
                "risk_score, priority, status, assignee, creator, sla_deadline, "
                "created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    alert_id,
                    title,
                    description,
                    host,
                    src_ip,
                    severity,
                    float(risk_score or 0),
                    priority,
                    "open",
                    assignee,
                    creator,
                    deadline,
                    stamp,
                    stamp,
                ),
            )
            ticket_id = int(cursor.lastrowid)
            self._add_comment_sync(ticket_id, creator, "create", "创建工单")
            self._conn.commit()
        logger.info("新建工单 #%s：%s（优先级 %s）", ticket_id, title, priority)
        return self.get(ticket_id)  # type: ignore[return-value]

    # ---------------- 查询 ----------------

    def get(self, ticket_id: int) -> dict[str, Any] | None:
        """按 ID 读取工单（含处置记录）。"""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM tickets WHERE id = ?", (ticket_id,)
            ).fetchone()
            if not row:
                return None
            comments = self._conn.execute(
                "SELECT * FROM ticket_comments WHERE ticket_id = ? ORDER BY id",
                (ticket_id,),
            ).fetchall()
        item = dict(row)
        item["id"] = str(item["id"])
        item["comments"] = [dict(c) for c in comments]
        item["overdue"] = _is_overdue(item)
        return item

    def list(
        self,
        page: int = 1,
        size: int = 20,
        status: str | None = None,
        assignee: str | None = None,
        priority: str | None = None,
        keyword: str | None = None,
        overdue_only: bool = False,
        hostnames: list[str] | None = None,
    ) -> tuple[int, list[dict[str, Any]]]:
        """分页查询工单（按创建时间倒序）。

        ``hostnames`` 为可见范围（None 表示不限）；传入空列表表示无可见工单。
        """
        clauses: list[str] = []
        params: list[Any] = []
        for column, value in (("status", status), ("assignee", assignee), ("priority", priority)):
            if value:
                clauses.append(f"{column} = ?")
                params.append(value)
        if keyword:
            pattern = f"%{keyword.strip()}%"
            clauses.append("(title LIKE ? OR IFNULL(description, '') LIKE ? OR IFNULL(host, '') LIKE ?)")
            params.extend([pattern] * 3)
        if overdue_only:
            # 已超期：有 SLA 期限、已过期、且仍未关闭
            clauses.append("sla_deadline IS NOT NULL AND sla_deadline < ? AND status != 'closed'")
            params.append(now_iso())
        if hostnames is not None:
            if not hostnames:
                clauses.append("1=0")
            else:
                conds: list[str] = []
                for name in hostnames:
                    conds.append("host = ?")
                    params.append(name)
                clauses.append("(" + " OR ".join(conds) + ")")
        where = " AND ".join(clauses) if clauses else "1=1"
        offset = max(0, (page - 1) * size)
        with self._lock:
            total = int(
                self._conn.execute(
                    f"SELECT COUNT(*) FROM tickets WHERE {where}", params
                ).fetchone()[0]
            )
            rows = self._conn.execute(
                f"SELECT * FROM tickets WHERE {where} ORDER BY id DESC LIMIT ? OFFSET ?",
                [*params, size, offset],
            ).fetchall()
        items = []
        for row in rows:
            item = dict(row)
            item["id"] = str(item["id"])
            item["overdue"] = _is_overdue(item)
            items.append(item)
        return total, items

    def stats(self, hostnames: list[str] | None = None) -> dict[str, Any]:
        """工单统计：各状态数量、超期数、按处理人分布；hostnames 非 None 时只统计这些主机。"""
        scope_sql = ""
        scope_params: list[Any] = []
        if hostnames is not None:
            if not hostnames:
                scope_sql = " AND 1=0"
            else:
                scope_sql = f" AND host IN ({','.join('?' * len(hostnames))})"
                scope_params = list(hostnames)
        with self._lock:
            by_status = {
                row["status"]: int(row["c"])
                for row in self._conn.execute(
                    "SELECT status, COUNT(*) c FROM tickets WHERE 1=1" + scope_sql + " GROUP BY status",
                    scope_params,
                )
            }
            by_assignee = {
                str(row["k"] or "未指派"): int(row["c"])
                for row in self._conn.execute(
                    "SELECT assignee k, COUNT(*) c FROM tickets "
                    "WHERE status != 'closed'" + scope_sql + " GROUP BY assignee ORDER BY c DESC",
                    scope_params,
                )
            }
            overdue = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM tickets WHERE sla_deadline IS NOT NULL "
                    "AND sla_deadline < ? AND status != 'closed'" + scope_sql,
                    (now_iso(), *scope_params),
                ).fetchone()[0]
            )
            total = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM tickets WHERE 1=1" + scope_sql, scope_params
                ).fetchone()[0]
            )
        return {
            "total": total,
            "by_status": {status: by_status.get(status, 0) for status in TICKET_STATUSES},
            "overdue": overdue,
            "by_assignee": by_assignee,
        }

    def find_by_alert(self, alert_id: str) -> dict[str, Any] | None:
        """按告警 ID 找未关闭的工单。"""
        with self._lock:
            row = self._conn.execute(
                "SELECT id FROM tickets WHERE alert_id = ? AND status != 'closed' "
                "ORDER BY id DESC LIMIT 1",
                (alert_id,),
            ).fetchone()
        return self.get(int(row["id"])) if row else None

    # ---------------- 流转 ----------------

    def update(
        self,
        ticket_id: int,
        status: str | None = None,
        assignee: str | None = None,
        priority: str | None = None,
        resolution: str | None = None,
        comment: str | None = None,
        operator: str | None = None,
    ) -> dict[str, Any]:
        """更新工单：状态流转校验 + 处置记录留痕。"""
        current = self.get(ticket_id)
        if not current:
            raise TicketError("工单不存在")

        fields: dict[str, Any] = {}
        if status and status != current["status"]:
            if status not in TICKET_STATUSES:
                raise TicketError(f"状态非法：{status}")
            allowed = ALLOWED_TRANSITIONS.get(current["status"], ())
            if status not in allowed:
                raise TicketError(
                    f"工单不能从「{current['status']}」直接变为「{status}」"
                )
            fields["status"] = status
            if status == "closed":
                fields["closed_at"] = now_iso()
        if assignee is not None:
            fields["assignee"] = assignee or None
        if priority:
            if priority not in PRIORITIES:
                raise TicketError(f"优先级非法：{priority}")
            fields["priority"] = priority
            hours = SLA_HOURS.get(priority, 24)
            fields["sla_deadline"] = (
                (datetime.now(timezone.utc) + timedelta(hours=hours)).isoformat() if hours else None
            )
        if resolution is not None:
            fields["resolution"] = resolution

        if not fields and not comment:
            return current

        fields["updated_at"] = now_iso()
        assignments = ", ".join(f"{column} = ?" for column in fields)
        with self._lock:
            self._conn.execute(
                f"UPDATE tickets SET {assignments} WHERE id = ?",
                [*fields.values(), ticket_id],
            )
            if status and status != current["status"]:
                self._add_comment_sync(
                    ticket_id,
                    operator,
                    "status",
                    f"状态 {current['status']} → {status}",
                )
            if comment:
                self._add_comment_sync(ticket_id, operator, "comment", comment)
            self._conn.commit()
        return self.get(ticket_id)  # type: ignore[return-value]

    def add_comment(self, ticket_id: int, content: str, author: str | None = None) -> dict[str, Any]:
        """追加一条处置记录。"""
        if not self.get(ticket_id):
            raise TicketError("工单不存在")
        if not (content or "").strip():
            raise TicketError("处置记录不能为空")
        with self._lock:
            self._add_comment_sync(ticket_id, author, "comment", content.strip())
            self._conn.commit()
        return self.get(ticket_id)  # type: ignore[return-value]

    def _add_comment_sync(self, ticket_id: int, author: str | None, action: str, content: str) -> None:
        """内部：写处置记录（调用方持锁）。"""
        self._conn.execute(
            "INSERT INTO ticket_comments (ticket_id, author, action, content, created_at) "
            "VALUES (?,?,?,?,?)",
            (ticket_id, author, action, content, now_iso()),
        )

    def delete(self, ticket_id: int) -> bool:
        """删除工单及其处置记录。"""
        with self._lock:
            cursor = self._conn.execute("DELETE FROM tickets WHERE id = ?", (ticket_id,))
            self._conn.execute("DELETE FROM ticket_comments WHERE ticket_id = ?", (ticket_id,))
            self._conn.commit()
        return cursor.rowcount > 0


def _infer_priority(severity: str | None, risk_score: float) -> str:
    """按风险分优先、其次按等级推断优先级。"""
    if risk_score >= 40:
        return "critical"
    if risk_score >= 20:
        return "high"
    if risk_score >= 8:
        return "medium"
    return PRIORITY_BY_RISK.get((severity or "").lower(), "medium")


def _is_overdue(ticket: dict[str, Any]) -> bool:
    """判断工单是否已超过 SLA 期限。"""
    deadline = ticket.get("sla_deadline")
    if not deadline or ticket.get("status") == "closed":
        return False
    try:
        return deadline < now_iso()
    except TypeError:  # 极端情况下无法比较时按未超期处理
        return False