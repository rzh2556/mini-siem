"""安全运营数据：漏洞生命周期、配置合规、安全知识库。

三个子功能都属于「台账型」数据——结构简单、写入不频繁、查询以筛选为主，
因此合并在一个模块里共用同一个 ops.db 连接与锁，避免每个功能单独起一套样板代码。
"""
from __future__ import annotations

import json
import logging
import threading
from datetime import datetime, timedelta, timezone
from typing import Any

logger = logging.getLogger(__name__)

# 漏洞生命周期：发现 → 评估 → 修复中 → 已修复 → 已复核（可忽略）
VULN_STATUSES = ("discovered", "assessing", "fixing", "fixed", "verified", "ignored")
# 允许的状态迁移
VULN_TRANSITIONS: dict[str, tuple[str, ...]] = {
    "discovered": ("assessing", "fixing", "ignored"),
    "assessing": ("fixing", "ignored"),
    "fixing": ("fixed", "ignored"),
    "fixed": ("verified", "fixing"),   # 复核不通过可以退回修复中
    "verified": (),
    "ignored": ("discovered",),
}

# 综合风险分：CVSS 加权（越高越危险）
SEVERITY_BY_CVSS: tuple[tuple[float, str], ...] = (
    (9.0, "critical"),
    (7.0, "high"),
    (4.0, "medium"),
    (0.0, "low"),
)


def now_iso() -> str:
    """统一时间字符串。"""
    return datetime.now(timezone.utc).isoformat()


def severity_from_cvss(cvss: float) -> str:
    """按 CVSS 分值推断漏洞严重等级。"""
    for threshold, severity in SEVERITY_BY_CVSS:
        if cvss >= threshold:
            return severity
    return "low"


class OpsError(ValueError):
    """业务错误。"""


class OperationsStore:
    """漏洞 / 合规 / 知识库的统一访问层。"""

    def __init__(self, conn, lock: threading.RLock) -> None:
        """复用 ops.db 的连接与锁。"""
        self._conn = conn
        self._lock = lock

    # ---------------- 漏洞 ----------------

    def add_vuln(self, payload: dict[str, Any], source: str | None = None) -> dict[str, Any]:
        """新增一条漏洞记录。"""
        title = (payload.get("title") or "").strip()
        if not title:
            raise OpsError("漏洞标题不能为空")
        cvss = float(payload.get("cvss") or 0)
        severity = payload.get("severity") or severity_from_cvss(cvss)
        stamp = now_iso()
        with self._lock:
            cursor = self._conn.execute(
                "INSERT INTO vulnerabilities (hostname, cve_id, title, description, severity, "
                "cvss, status, source, solution, discovered_at, updated_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (
                    payload.get("hostname"),
                    payload.get("cve_id"),
                    title,
                    payload.get("description"),
                    severity,
                    cvss,
                    "discovered",
                    source or payload.get("source"),
                    payload.get("solution"),
                    stamp,
                    stamp,
                ),
            )
            self._conn.commit()
            return self._get_vuln_sync(int(cursor.lastrowid))  # type: ignore[return-value]

    def bulk_add_vulns(self, items: list[dict[str, Any]], source: str | None = None) -> dict[str, int]:
        """批量导入漏洞，返回 {imported, skipped}。"""
        imported = skipped = 0
        for item in items:
            try:
                self.add_vuln(item, source)
                imported += 1
            except OpsError:
                skipped += 1
        return {"imported": imported, "skipped": skipped}

    def _get_vuln_sync(self, vuln_id: int) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT * FROM vulnerabilities WHERE id = ?", (vuln_id,)
        ).fetchone()
        return self._vuln_view(row) if row else None

    def get_vuln(self, vuln_id: int) -> dict[str, Any] | None:
        """按 ID 读取漏洞。"""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM vulnerabilities WHERE id = ?", (vuln_id,)
            ).fetchone()
        return self._vuln_view(row) if row else None

    @staticmethod
    def _vuln_view(row: Any) -> dict[str, Any]:
        item = dict(row)
        item["id"] = str(item["id"])
        item["cvss"] = float(item.get("cvss") or 0)
        return item

    def list_vulns(
        self,
        page: int = 1,
        size: int = 20,
        status: str | None = None,
        severity: str | None = None,
        hostname: str | None = None,
        keyword: str | None = None,
        hostnames: list[str] | None = None,
    ) -> tuple[int, list[dict[str, Any]]]:
        """分页查询漏洞；hostnames 非 None 时只返回这些主机（空列表表示无可见数据）。"""
        clauses: list[str] = []
        params: list[Any] = []
        for column, value in (("status", status), ("severity", severity), ("hostname", hostname)):
            if value:
                clauses.append(f"{column} = ?")
                params.append(value)
        if hostnames is not None:
            if not hostnames:
                clauses.append("1=0")
            else:
                clauses.append(f"hostname IN ({','.join('?' * len(hostnames))})")
                params.extend(hostnames)
        if keyword:
            pattern = f"%{keyword.strip()}%"
            clauses.append("(title LIKE ? OR IFNULL(cve_id, '') LIKE ? OR IFNULL(hostname, '') LIKE ?)")
            params.extend([pattern] * 3)
        where = " AND ".join(clauses) if clauses else "1=1"
        offset = max(0, (page - 1) * size)
        with self._lock:
            total = int(
                self._conn.execute(
                    f"SELECT COUNT(*) FROM vulnerabilities WHERE {where}", params
                ).fetchone()[0]
            )
            rows = self._conn.execute(
                f"SELECT * FROM vulnerabilities WHERE {where} "
                f"ORDER BY CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 "
                f"WHEN 'medium' THEN 2 ELSE 1 END DESC, id DESC LIMIT ? OFFSET ?",
                [*params, size, offset],
            ).fetchall()
        return total, [self._vuln_view(row) for row in rows]

    def update_vuln(self, vuln_id: int, changes: dict[str, Any]) -> dict[str, Any]:
        """更新漏洞：状态迁移校验 + 时间戳维护。"""
        current = self.get_vuln(vuln_id)
        if not current:
            raise OpsError("漏洞不存在")
        fields: dict[str, Any] = {}
        new_status = changes.get("status")
        if new_status and new_status != current["status"]:
            if new_status not in VULN_STATUSES:
                raise OpsError(f"状态非法：{new_status}")
            if new_status not in VULN_TRANSITIONS.get(current["status"], ()):
                raise OpsError(f"漏洞不能从「{current['status']}」直接变为「{new_status}」")
            fields["status"] = new_status
            if new_status == "fixed":
                fields["fixed_at"] = now_iso()
            elif new_status == "verified":
                fields["verified_at"] = now_iso()
        for key in ("severity", "solution", "hostname"):
            if changes.get(key) is not None:
                fields[key] = changes[key]
        if not fields:
            return current
        fields["updated_at"] = now_iso()
        assignments = ", ".join(f"{column} = ?" for column in fields)
        with self._lock:
            self._conn.execute(
                f"UPDATE vulnerabilities SET {assignments} WHERE id = ?",
                [*fields.values(), vuln_id],
            )
            self._conn.commit()
        return self.get_vuln(vuln_id)  # type: ignore[return-value]

    def delete_vuln(self, vuln_id: int) -> bool:
        """删除漏洞。"""
        with self._lock:
            cursor = self._conn.execute("DELETE FROM vulnerabilities WHERE id = ?", (vuln_id,))
            self._conn.commit()
        return cursor.rowcount > 0

    def vuln_stats(self, hostnames: list[str] | None = None) -> dict[str, Any]:
        """漏洞统计：状态 / 严重性 / 主机分布与逾期未修数量。

        hostnames 非 None 时只统计这些主机（空列表表示无可见数据）。
        """
        scope_sql = ""
        scope_params: list[Any] = []
        if hostnames is not None:
            if not hostnames:
                scope_sql = " AND 1=0"
            else:
                scope_sql = f" AND hostname IN ({','.join('?' * len(hostnames))})"
                scope_params = list(hostnames)
        with self._lock:
            by_status = {
                row["status"]: int(row["c"])
                for row in self._conn.execute(
                    "SELECT status, COUNT(*) c FROM vulnerabilities WHERE 1=1" + scope_sql + " GROUP BY status",
                    scope_params,
                )
            }
            by_severity = {
                row["severity"]: int(row["c"])
                for row in self._conn.execute(
                    "SELECT severity, COUNT(*) c FROM vulnerabilities WHERE 1=1" + scope_sql + " GROUP BY severity",
                    scope_params,
                )
            }
            by_host = [
                {"hostname": row["k"] or "未指定", "count": int(row["c"])}
                for row in self._conn.execute(
                    "SELECT hostname k, COUNT(*) c FROM vulnerabilities "
                    "WHERE status NOT IN ('verified','ignored')" + scope_sql +
                    " GROUP BY hostname ORDER BY c DESC LIMIT 20",
                    scope_params,
                )
            ]
            total = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM vulnerabilities WHERE 1=1" + scope_sql, scope_params
                ).fetchone()[0]
            )
            # 逾期未修：高危以上、发现超过 30 天仍未修复
            overdue_days = 30
            cutoff = (datetime.now(timezone.utc) - timedelta(days=overdue_days)).isoformat()
            overdue = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM vulnerabilities WHERE status NOT IN ('fixed','verified','ignored') "
                    "AND severity IN ('critical','high') AND discovered_at < ?" + scope_sql,
                    [cutoff, *scope_params],
                ).fetchone()[0]
            )
        return {
            "total": total,
            "by_status": {status: by_status.get(status, 0) for status in VULN_STATUSES},
            "by_severity": {sev: by_severity.get(sev, 0) for sev in ("critical", "high", "medium", "low")},
            "by_host": by_host,
            "overdue": overdue,
            "overdue_days": overdue_days,
        }

    # ---------------- 配置合规 ----------------

    def save_compliance(self, results: list[dict[str, Any]], baseline: str) -> int:
        """覆盖保存某次基线检查结果（同一基线 + 主机 + 检查项只留最新一条）。"""
        stamp = now_iso()
        with self._lock:
            self._conn.execute("DELETE FROM compliance_checks WHERE baseline = ?", (baseline,))
            self._conn.executemany(
                "INSERT INTO compliance_checks "
                "(baseline, item_id, title, hostname, status, detail, checked_at) "
                "VALUES (?,?,?,?,?,?,?)",
                [
                    (
                        baseline,
                        item["item_id"],
                        item["title"],
                        item.get("hostname"),
                        item["status"],
                        item.get("detail"),
                        stamp,
                    )
                    for item in results
                ],
            )
            self._conn.commit()
        return len(results)

    def list_compliance(
        self, baseline: str | None = None, hostnames: list[str] | None = None
    ) -> list[dict[str, Any]]:
        """列出合规检查结果；hostnames 非 None 时只返回这些主机（空列表表示无可见数据）。"""
        clauses: list[str] = []
        params: list[Any] = []
        if baseline:
            clauses.append("baseline = ?")
            params.append(baseline)
        if hostnames is not None:
            if not hostnames:
                clauses.append("1=0")
            else:
                clauses.append(f"hostname IN ({','.join('?' * len(hostnames))})")
                params.extend(hostnames)
        where = " AND ".join(clauses) if clauses else "1=1"
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM compliance_checks WHERE {where} ORDER BY baseline, item_id, hostname",
                params,
            ).fetchall()
        return [dict(row) for row in rows]

    def compliance_stats(self, hostnames: list[str] | None = None) -> dict[str, Any]:
        """合规统计：整体通过率与各基线、各检查项的通过情况（可按主机范围过滤）。"""
        scope_sql = ""
        scope_params: list[Any] = []
        if hostnames is not None:
            if not hostnames:
                scope_sql = " WHERE 1=0"
            else:
                scope_sql = f" WHERE hostname IN ({','.join('?' * len(hostnames))})"
                scope_params = list(hostnames)
        with self._lock:
            rows = self._conn.execute(
                "SELECT baseline, item_id, title, status FROM compliance_checks" + scope_sql,
                scope_params,
            ).fetchall()
        total = len(rows)
        passed = sum(1 for row in rows if row["status"] == "pass")
        failed = sum(1 for row in rows if row["status"] == "fail")
        unknown = sum(1 for row in rows if row["status"] == "unknown")
        by_baseline: dict[str, dict[str, int]] = {}
        by_item: dict[str, dict[str, Any]] = {}
        for row in rows:
            base = by_baseline.setdefault(row["baseline"], {"pass": 0, "fail": 0, "unknown": 0})
            base[row["status"]] = base.get(row["status"], 0) + 1
            item = by_item.setdefault(
                row["item_id"],
                {"item_id": row["item_id"], "title": row["title"], "pass": 0, "fail": 0, "unknown": 0},
            )
            item[row["status"]] = item.get(row["status"], 0) + 1
        return {
            "total": total,
            "passed": passed,
            "failed": failed,
            "unknown": unknown,
            "pass_rate": round(passed / total * 100, 1) if total else 0.0,
            "by_baseline": by_baseline,
            "by_item": sorted(by_item.values(), key=lambda item: item["fail"], reverse=True),
        }

    # ---------------- 知识库 ----------------

    def add_article(self, payload: dict[str, Any], author: str | None = None,
                    source: str = "manual") -> dict[str, Any]:
        """新增知识条目。"""
        title = (payload.get("title") or "").strip()
        content = (payload.get("content") or "").strip()
        if not title or not content:
            raise OpsError("标题与内容不能为空")
        stamp = now_iso()
        with self._lock:
            cursor = self._conn.execute(
                "INSERT INTO kb_articles (title, category, tags, content, author, source, "
                "created_at, updated_at) VALUES (?,?,?,?,?,?,?,?)",
                (
                    title,
                    payload.get("category") or "其他",
                    json.dumps(payload.get("tags") or [], ensure_ascii=False),
                    content,
                    author,
                    source,
                    stamp,
                    stamp,
                ),
            )
            self._conn.commit()
            return self.get_article(int(cursor.lastrowid))  # type: ignore[return-value]

    @staticmethod
    def _article_view(row: Any) -> dict[str, Any]:
        item = dict(row)
        item["id"] = str(item["id"])
        try:
            item["tags"] = json.loads(item.get("tags") or "[]")
        except ValueError:
            item["tags"] = []
        return item

    def get_article(self, article_id: int) -> dict[str, Any] | None:
        """按 ID 读取知识条目。"""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM kb_articles WHERE id = ?", (article_id,)
            ).fetchone()
        return self._article_view(row) if row else None

    def list_articles(
        self,
        page: int = 1,
        size: int = 20,
        category: str | None = None,
        keyword: str | None = None,
    ) -> tuple[int, list[dict[str, Any]], dict[str, int]]:
        """分页查询知识条目，返回 (总数, 本页条目, 各分类计数)。"""
        clauses: list[str] = []
        params: list[Any] = []
        if category:
            clauses.append("category = ?")
            params.append(category)
        if keyword:
            pattern = f"%{keyword.strip()}%"
            clauses.append("(title LIKE ? OR content LIKE ?)")
            params.extend([pattern] * 2)
        where = " AND ".join(clauses) if clauses else "1=1"
        offset = max(0, (page - 1) * size)
        with self._lock:
            total = int(
                self._conn.execute(
                    f"SELECT COUNT(*) FROM kb_articles WHERE {where}", params
                ).fetchone()[0]
            )
            rows = self._conn.execute(
                f"SELECT * FROM kb_articles WHERE {where} ORDER BY id DESC LIMIT ? OFFSET ?",
                [*params, size, offset],
            ).fetchall()
            categories = {
                row["category"]: int(row["c"])
                for row in self._conn.execute(
                    "SELECT category, COUNT(*) c FROM kb_articles GROUP BY category"
                )
            }
        items = []
        for row in rows:
            item = self._article_view(row)
            # 列表不返回完整正文，避免响应过大
            item["excerpt"] = (item.pop("content") or "")[:200]
            items.append(item)
        return total, items, categories

    def update_article(self, article_id: int, payload: dict[str, Any]) -> dict[str, Any]:
        """更新知识条目。"""
        fields: dict[str, Any] = {}
        for key in ("title", "category", "content"):
            if payload.get(key) is not None:
                fields[key] = payload[key]
        if payload.get("tags") is not None:
            fields["tags"] = json.dumps(payload["tags"], ensure_ascii=False)
        if not fields:
            raise OpsError("没有需要修改的内容")
        fields["updated_at"] = now_iso()
        assignments = ", ".join(f"{column} = ?" for column in fields)
        with self._lock:
            cursor = self._conn.execute(
                f"UPDATE kb_articles SET {assignments} WHERE id = ?",
                [*fields.values(), article_id],
            )
            self._conn.commit()
        if not cursor.rowcount:
            raise OpsError("知识条目不存在")
        return self.get_article(article_id)  # type: ignore[return-value]

    def delete_article(self, article_id: int) -> bool:
        """删除知识条目。"""
        with self._lock:
            cursor = self._conn.execute("DELETE FROM kb_articles WHERE id = ?", (article_id,))
            self._conn.commit()
        return cursor.rowcount > 0