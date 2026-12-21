"""威胁情报：IOC 库、匹配与风险分加权。

设计要点：

- **IOC 类型**：ip / domain / url / hash / user_agent。IP 与域名是最高频的两类；
- **TTL**：IOC 带 ``expires_at``，过期后自动失效（不真删，便于复查情报源质量）；
- **匹配**：日志入库时用事件里的 src_ip / dst_ip / url / user_agent 去比对，
  命中则给告警打 ``threat_intel`` 标签并提升风险分（由 aggregator 完成）；
- **命中计数**：记录命中次数与最近命中时间，用于后续评估情报质量。

匹配走内存索引（启动时载入全部未过期 IOC），避免在日志热路径上查库。
"""
from __future__ import annotations

import logging
import re
import threading
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

# 从日志原文里提取域名 / 哈希候选，再拿去内存索引里精确比对（不是子串匹配）
_DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b")
_HASH_RE = re.compile(r"\b[0-9a-fA-F]{32,64}\b")

IOC_TYPES = ("ip", "domain", "url", "hash", "user_agent")
# 威胁类型
THREAT_TYPES = (
    "malware",      # 恶意软件
    "botnet",       # 僵尸网络
    "scanner",      # 扫描器
    "bruteforce",   # 爆破
    "c2",           # 命令控制
    "phishing",     # 钓鱼
    "mining",       # 挖矿
    "unknown",      # 未知
)
# 威胁类型 -> 命中时的风险分加成系数（乘在风险分上）
THREAT_WEIGHTS: dict[str, float] = {
    "malware": 1.5,
    "botnet": 1.4,
    "c2": 1.6,
    "bruteforce": 1.2,
    "scanner": 1.1,
    "phishing": 1.3,
    "mining": 1.2,
    "unknown": 1.1,
}
DEFAULT_THREAT_WEIGHT = 1.1

# 内存索引刷新间隔（秒）：新导入的 IOC 最多这么久后生效
REFRESH_SECONDS = 60


def now_iso() -> str:
    """统一时间字符串。"""
    return datetime.now(timezone.utc).isoformat()


class IntelError(ValueError):
    """情报业务错误。"""


class IntelStore:
    """IOC 库：增删查、批量导入、内存索引与匹配。"""

    def __init__(self, conn, lock: threading.RLock) -> None:
        """复用 ops.db 的连接与锁。"""
        self._conn = conn
        self._lock = lock
        self._index: dict[str, set[str]] = {t: set() for t in IOC_TYPES}
        self._threat: dict[tuple[str, str], str] = {}
        self._loaded_at: datetime | None = None
        self.refresh(force=True)

    # ---------------- 内存索引 ----------------

    def refresh(self, force: bool = False) -> int:
        """重新载入未过期 IOC 到内存索引，返回索引条目数。"""
        now = datetime.now(timezone.utc)
        if not force and self._loaded_at and (now - self._loaded_at).total_seconds() < REFRESH_SECONDS:
            return sum(len(values) for values in self._index.values())
        with self._lock:
            rows = self._conn.execute(
                "SELECT ioc_type, value, threat FROM iocs "
                "WHERE expires_at IS NULL OR expires_at > ?",
                (now.isoformat(),),
            ).fetchall()
        index: dict[str, set[str]] = {t: set() for t in IOC_TYPES}
        threat: dict[tuple[str, str], str] = {}
        for row in rows:
            ioc_type = row["ioc_type"]
            value = str(row["value"]).lower()
            if ioc_type in index:
                index[ioc_type].add(value)
                threat[(ioc_type, value)] = row["threat"] or "unknown"
        self._index = index
        self._threat = threat
        self._loaded_at = now
        return sum(len(values) for values in index.values())

    def match(self, event: Any) -> dict[str, Any] | None:
        """用一条日志事件比对 IOC，命中返回情报信息，否则 None。

        只比对最关键的几类实体：源/目的 IP、URL、User-Agent。
        用精确匹配而不是子串匹配：子串匹配在 URL 上误报率极高。
        """
        # 每次匹配前尝试刷新（refresh 内部有 60 秒节流）：否则过期 IOC 会一直留在内存索引里
        self.refresh()
        candidates: list[tuple[str, str]] = []
        for ip in (getattr(event, "src_ip", None), getattr(event, "dst_ip", None)):
            if ip:
                candidates.append(("ip", str(ip).lower()))
        url = getattr(event, "url", None)
        if url:
            candidates.append(("url", str(url).lower()))
            try:
                hostname = urlsplit(str(url)).hostname
            except ValueError:
                hostname = None
            if hostname:
                candidates.append(("domain", hostname.lower()))
        if getattr(event, "user_agent", None):
            # UA 取前 120 字符做归一化，避免长 UA 尾部差异导致漏匹配
            candidates.append(("user_agent", str(event.user_agent).lower()[:120]))

        # 域名 / 哈希：日志事件没有独立字段，从原文里提取候选再精确比对
        if self._index.get("domain") or self._index.get("hash"):
            text = f"{getattr(event, 'message', None) or ''}\n{getattr(event, 'raw', None) or ''}"
            if text:
                if self._index.get("domain"):
                    for domain in _DOMAIN_RE.findall(text.lower()):
                        candidates.append(("domain", domain))
                if self._index.get("hash"):
                    for digest in _HASH_RE.findall(text):
                        candidates.append(("hash", digest.lower()))

        for ioc_type, value in candidates:
            if value in self._index.get(ioc_type, ()):
                threat = self._threat.get((ioc_type, value), "unknown")
                return {
                    "ioc_type": ioc_type,
                    "value": value,
                    "threat": threat,
                    "weight": THREAT_WEIGHTS.get(threat, DEFAULT_THREAT_WEIGHT),
                }
        return None

    def record_hit(self, ioc_type: str, value: str) -> None:
        """累加某个 IOC 的命中计数（异步旁路，失败只记日志）。"""
        try:
            with self._lock:
                self._conn.execute(
                    "UPDATE iocs SET hits = hits + 1, last_hit = ? "
                    "WHERE ioc_type = ? AND value = ?",
                    (now_iso(), ioc_type, value),
                )
                self._conn.commit()
        except Exception as exc:  # noqa: BLE001 - 统计失败不影响检测
            logger.debug("记录情报命中失败：%s", exc)

    # ---------------- CRUD ----------------

    def add(
        self,
        ioc_type: str,
        value: str,
        threat: str = "unknown",
        severity: str = "medium",
        source: str | None = None,
        note: str | None = None,
        ttl_days: int | None = None,
        operator: str | None = None,
    ) -> dict[str, Any]:
        """新增或更新一条 IOC（同类型同值视为同一条，更新其属性）。"""
        self._validate(ioc_type, value, threat)
        expires = (
            (datetime.now(timezone.utc) + timedelta(days=ttl_days)).isoformat()
            if ttl_days
            else None
        )
        with self._lock:
            self._conn.execute(
                "INSERT INTO iocs (ioc_type, value, threat, severity, source, note, expires_at, created_at) "
                "VALUES (?,?,?,?,?,?,?,?) "
                "ON CONFLICT(ioc_type, value) DO UPDATE SET threat = excluded.threat, "
                "severity = excluded.severity, source = excluded.source, "
                "note = excluded.note, expires_at = excluded.expires_at",
                (ioc_type, value.strip(), threat, severity, source or operator, note, expires, now_iso()),
            )
            self._conn.commit()
        self.refresh(force=True)
        return self.get(ioc_type, value)  # type: ignore[return-value]

    def bulk_import(self, items: list[dict[str, Any]], source: str | None = None) -> dict[str, int]:
        """批量导入 IOC，返回 {imported, updated, skipped}。"""
        imported = updated = skipped = 0
        with self._lock:
            existing = {
                (row["ioc_type"], row["value"])
                for row in self._conn.execute("SELECT ioc_type, value FROM iocs")
            }
        for item in items:
            try:
                self._validate(item.get("ioc_type", ""), item.get("value", ""), item.get("threat", "unknown"))
            except IntelError:
                skipped += 1
                continue
            key = (item["ioc_type"], str(item["value"]).strip())
            was_existing = key in existing
            try:
                self.add(
                    ioc_type=item["ioc_type"],
                    value=item["value"],
                    threat=item.get("threat") or "unknown",
                    severity=item.get("severity") or "medium",
                    source=item.get("source") or source,
                    note=item.get("note"),
                    ttl_days=item.get("ttl_days"),
                )
            except IntelError:
                skipped += 1
                continue
            if was_existing:
                updated += 1
            else:
                imported += 1
                existing.add(key)
        return {"imported": imported, "updated": updated, "skipped": skipped}

    @staticmethod
    def _validate(ioc_type: str, value: str, threat: str) -> None:
        """校验 IOC 类型、值与威胁类型。"""
        if ioc_type not in IOC_TYPES:
            raise IntelError(f"不支持的 IOC 类型：{ioc_type}")
        if not (value or "").strip():
            raise IntelError("IOC 值不能为空")
        if threat not in THREAT_TYPES:
            raise IntelError(f"不支持的威胁类型：{threat}")

    def get(self, ioc_type: str, value: str) -> dict[str, Any] | None:
        """按类型与值读取一条 IOC。"""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM iocs WHERE ioc_type = ? AND value = ?", (ioc_type, value.strip())
            ).fetchone()
        return dict(row) if row else None

    def list(
        self,
        page: int = 1,
        size: int = 20,
        ioc_type: str | None = None,
        threat: str | None = None,
        keyword: str | None = None,
        active_only: bool = True,
    ) -> tuple[int, list[dict[str, Any]]]:
        """分页查询 IOC。"""
        clauses: list[str] = []
        params: list[Any] = []
        if ioc_type:
            clauses.append("ioc_type = ?")
            params.append(ioc_type)
        if threat:
            clauses.append("threat = ?")
            params.append(threat)
        if keyword:
            clauses.append("value LIKE ?")
            params.append(f"%{keyword.strip()}%")
        if active_only:
            clauses.append("(expires_at IS NULL OR expires_at > ?)")
            params.append(now_iso())
        where = " AND ".join(clauses) if clauses else "1=1"
        offset = max(0, (page - 1) * size)
        with self._lock:
            total = int(
                self._conn.execute(f"SELECT COUNT(*) FROM iocs WHERE {where}", params).fetchone()[0]
            )
            rows = self._conn.execute(
                f"SELECT * FROM iocs WHERE {where} ORDER BY id DESC LIMIT ? OFFSET ?",
                [*params, size, offset],
            ).fetchall()
        return total, [dict(row) for row in rows]

    def stats(self) -> dict[str, Any]:
        """情报统计：各类型数量、活跃数、过期数、命中 TOP。"""
        now = now_iso()
        with self._lock:
            by_type = {
                row["ioc_type"]: int(row["c"])
                for row in self._conn.execute("SELECT ioc_type, COUNT(*) c FROM iocs GROUP BY ioc_type")
            }
            by_threat = {
                row["threat"]: int(row["c"])
                for row in self._conn.execute("SELECT threat, COUNT(*) c FROM iocs GROUP BY threat")
            }
            total = int(self._conn.execute("SELECT COUNT(*) FROM iocs").fetchone()[0])
            active = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM iocs WHERE expires_at IS NULL OR expires_at > ?", (now,)
                ).fetchone()[0]
            )
            top = [
                dict(row)
                for row in self._conn.execute(
                    "SELECT value, ioc_type, threat, hits, last_hit FROM iocs "
                    "WHERE hits > 0 ORDER BY hits DESC LIMIT 10"
                )
            ]
        return {
            "total": total,
            "active": active,
            "expired": total - active,
            "by_type": by_type,
            "by_threat": by_threat,
            "top_hits": top,
        }

    def delete(self, ioc_id: int) -> bool:
        """删除一条 IOC。"""
        with self._lock:
            cursor = self._conn.execute("DELETE FROM iocs WHERE id = ?", (ioc_id,))
            self._conn.commit()
        self.refresh(force=True)
        return cursor.rowcount > 0