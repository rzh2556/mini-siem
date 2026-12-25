"""自动化响应编排：把「触发条件 → 有序动作」组成剧本；支持 dry_run、失败隔离与幂等动作。"""
from __future__ import annotations

import json
import logging
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable

logger = logging.getLogger(__name__)

ACTION_TYPES: dict[str, str] = {
    "ban_ip": "封禁源 IP（联动防火墙）",
    "unban_ip": "解封 IP",
    "create_ticket": "创建工单",
    "notify": "发送预警通知",
    "tag_alert": "给告警打标签",
    "close_alert": "关闭告警",
    "webhook": "调用外部 Webhook",
    "wait": "等待若干秒",
}

TRIGGER_FIELDS: dict[str, str] = {
    "min_risk_level": "最低风险等级",
    "min_risk_score": "最低风险分",
    "severity": "规则等级（可多选）",
    "rule_ids": "指定规则 ID（可多选）",
    "hosts": "指定主机（可多选）",
    "only_realtime": "仅实时采集的告警",
}

RISK_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}

# 执行记录保留条数
MAX_RUNS = 500


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Playbook:

    id: str
    name: str
    description: str = ""
    enabled: bool = True
    trigger: dict[str, Any] = field(default_factory=dict)
    actions: list[dict[str, Any]] = field(default_factory=list)
    stop_on_error: bool = False
    dry_run: bool = False
    cooldown_seconds: int = 300
    created_at: str = field(default_factory=now_iso)
    updated_at: str = field(default_factory=now_iso)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "enabled": self.enabled,
            "trigger": self.trigger,
            "actions": self.actions,
            "stop_on_error": self.stop_on_error,
            "dry_run": self.dry_run,
            "cooldown_seconds": self.cooldown_seconds,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "Playbook":
        known = {
            "id", "name", "description", "enabled", "trigger", "actions",
            "stop_on_error", "dry_run", "cooldown_seconds", "created_at", "updated_at",
        }
        return cls(**{key: value for key, value in raw.items() if key in known})


def matches(trigger: dict[str, Any], alert: dict[str, Any], realtime: bool = False) -> tuple[bool, str]:
    """判断告警是否满足剧本触发条件，返回 (是否命中, 原因说明)。"""
    if not trigger:
        return True, "无触发条件"

    level = str(alert.get("risk_level") or alert.get("severity") or "low")
    min_level = trigger.get("min_risk_level")
    if min_level and RISK_ORDER.get(level, 1) < RISK_ORDER.get(str(min_level), 3):
        return False, f"风险等级 {level} 低于要求 {min_level}"

    min_score = trigger.get("min_risk_score")
    if min_score:
        score = float(alert.get("risk_score") or 0)
        if score < float(min_score):
            return False, f"风险分 {score} 低于要求 {min_score}"

    severities = trigger.get("severity")
    if severities and alert.get("severity") not in severities:
        return False, f"规则等级 {alert.get('severity')} 不在指定范围"

    rule_ids = trigger.get("rule_ids")
    if rule_ids and alert.get("rule_id") not in rule_ids:
        return False, "规则 ID 不匹配"

    hosts = trigger.get("hosts")
    if hosts and alert.get("host") not in hosts:
        return False, "主机不匹配"

    if trigger.get("only_realtime") and not realtime:
        return False, "仅对实时采集的告警生效，本次为历史数据"

    return True, "条件命中"


class ResponseEngine:

    def __init__(self) -> None:
        self.playbooks: dict[str, Playbook] = {}
        self.runs: list[dict[str, Any]] = []
        self._last_fired: dict[tuple[str, str, str], datetime] = {}
        self._lock = threading.RLock()
        self._registry: dict[str, Callable[[dict[str, Any], dict[str, Any]], Awaitable[dict[str, Any]]]] = {}


    def register(
        self, action_type: str, handler: Callable[[dict[str, Any], dict[str, Any]], Awaitable[dict[str, Any]]]
    ) -> None:
        self._registry[action_type] = handler


    def upsert(self, playbook: Playbook) -> Playbook:
        playbook.updated_at = now_iso()
        with self._lock:
            if playbook.id in self.playbooks:
                playbook.created_at = self.playbooks[playbook.id].created_at
            self.playbooks[playbook.id] = playbook
        return playbook

    def delete(self, playbook_id: str) -> bool:
        with self._lock:
            return self.playbooks.pop(playbook_id, None) is not None

    def get(self, playbook_id: str) -> Playbook | None:
        return self.playbooks.get(playbook_id)

    def list(self) -> list[Playbook]:
        return sorted(self.playbooks.values(), key=lambda item: item.id)


    async def handle_alert(self, alert: dict[str, Any], realtime: bool = False) -> list[dict[str, Any]]:
        """对一条告警依次判定所有启用的剧本，命中则执行，返回本次的执行记录列表。"""
        fired: list[dict[str, Any]] = []
        for playbook in self.list():
            if not playbook.enabled:
                continue
            matched, reason = matches(playbook.trigger, alert, realtime)
            if not matched:
                continue
            if self._in_cooldown(playbook, alert):
                continue
            fired.append(await self.execute(playbook, alert, reason))
        return fired

    def _in_cooldown(self, playbook: Playbook, alert: dict[str, Any]) -> bool:
        key = (playbook.id, str(alert.get("rule_id") or ""), str(alert.get("host") or ""))
        now = datetime.now(timezone.utc)
        last = self._last_fired.get(key)
        if last and (now - last).total_seconds() < playbook.cooldown_seconds:
            return True
        self._last_fired[key] = now
        return False

    async def execute(
        self, playbook: Playbook, alert: dict[str, Any], trigger_reason: str = "手动执行"
    ) -> dict[str, Any]:
        started = now_iso()
        results: list[dict[str, Any]] = []
        stopped = False

        for index, action in enumerate(playbook.actions):
            action_type = action.get("type", "")
            if stopped:
                results.append(
                    {
                        "index": index,
                        "type": action_type,
                        "status": "skipped",
                        "message": "前一个动作失败，已停止后续动作",
                    }
                )
                continue

            if action_type not in self._registry:
                results.append(
                    {
                        "index": index,
                        "type": action_type,
                        "status": "failed",
                        "message": f"未知动作类型：{action_type}",
                    }
                )
                if playbook.stop_on_error:
                    stopped = True
                continue

            if playbook.dry_run:
                results.append(
                    {
                        "index": index,
                        "type": action_type,
                        "status": "dry_run",
                        "message": f"演练模式：本应执行 {ACTION_TYPES.get(action_type, action_type)}",
                    }
                )
                continue

            try:
                outcome = await self._registry[action_type](action, alert)
                results.append(
                    {"index": index, "type": action_type, "status": "success", **outcome}
                )
            except Exception as exc:  # noqa: BLE001 - 单动作失败按剧本策略处理
                logger.warning("剧本 %s 的动作 %s 执行失败：%s", playbook.id, action_type, exc)
                results.append(
                    {"index": index, "type": action_type, "status": "failed", "message": str(exc)}
                )
                if playbook.stop_on_error:
                    stopped = True

        succeeded = sum(1 for item in results if item["status"] == "success")
        failed = sum(1 for item in results if item["status"] == "failed")
        record = {
            "id": f"{playbook.id}-{int(datetime.now(timezone.utc).timestamp() * 1000)}",
            "playbook_id": playbook.id,
            "playbook_name": playbook.name,
            "alert_id": alert.get("id"),
            "rule_name": alert.get("rule_name"),
            "host": alert.get("host"),
            "src_ip": alert.get("src_ip"),
            "risk_level": alert.get("risk_level") or alert.get("severity"),
            "risk_score": alert.get("risk_score"),
            "trigger_reason": trigger_reason,
            "dry_run": playbook.dry_run,
            "started_at": started,
            "finished_at": now_iso(),
            "results": results,
            "succeeded": succeeded,
            "failed": failed,
        }
        with self._lock:
            self.runs.insert(0, record)
            del self.runs[MAX_RUNS:]
        return record

    def recent_runs(self, limit: int = 50) -> list[dict[str, Any]]:
        return self.runs[:limit]

    def stats(self, hostnames: list[str] | None = None) -> dict[str, Any]:
        runs = self.runs if hostnames is None else [
            run for run in self.runs if str(run.get("host") or "") in hostnames
        ]
        total = len(runs)
        succeeded = sum(1 for run in runs if run["failed"] == 0)
        failed = sum(1 for run in runs if run["failed"] > 0)
        return {
            "playbooks": len(self.playbooks),
            "enabled": sum(1 for item in self.playbooks.values() if item.enabled),
            "runs": total,
            "succeeded": succeeded,
            "failed": failed,
            "success_rate": round(succeeded / total * 100, 1) if total else 0.0,
        }

    def prune(self) -> None:
        cutoff = datetime.now(timezone.utc).timestamp() - 3600
        for key in [key for key, moment in self._last_fired.items() if moment.timestamp() < cutoff]:
            self._last_fired.pop(key, None)



DEFAULT_PLAYBOOKS: tuple[dict[str, Any], ...] = (
    {
        "id": "default-ban-critical",
        "name": "严重告警自动封禁",
        "description": "风险等级达到严重时封禁源 IP，并创建工单跟踪",
        "enabled": False,
        "trigger": {"min_risk_level": "critical", "only_realtime": True},
        "actions": [
            {"type": "ban_ip", "seconds": 3600},
            {"type": "create_ticket", "priority": "critical"},
            {"type": "notify"},
        ],
        "stop_on_error": False,
        "dry_run": True,
        "cooldown_seconds": 600,
    },
    {
        "id": "default-ticket-high",
        "name": "高危告警建单",
        "description": "风险等级达到高危时自动创建工单并指派",
        "enabled": False,
        "trigger": {"min_risk_level": "high"},
        "actions": [
            {"type": "tag_alert", "tags": ["auto_triaged"]},
            {"type": "create_ticket", "priority": "high", "assignee": ""},
        ],
        "stop_on_error": False,
        "dry_run": False,
        "cooldown_seconds": 300,
    },
)


def load_default_playbooks(engine: ResponseEngine) -> int:
    if engine.playbooks:
        return 0
    for raw in DEFAULT_PLAYBOOKS:
        engine.upsert(Playbook.from_dict(raw))
    return len(DEFAULT_PLAYBOOKS)


def dump_playbooks(engine: ResponseEngine) -> str:
    return json.dumps([item.to_dict() for item in engine.list()], ensure_ascii=False)


def restore_playbooks(engine: ResponseEngine, payload: str | None) -> int:
    if not payload:
        return 0
    try:
        items = json.loads(payload)
    except (TypeError, ValueError):
        logger.warning("响应剧本持久化内容损坏，已忽略")
        return 0
    count = 0
    for raw in items if isinstance(items, list) else []:
        try:
            engine.upsert(Playbook.from_dict(raw))
            count += 1
        except (TypeError, ValueError) as exc:
            logger.warning("恢复响应剧本失败：%s", exc)
    return count