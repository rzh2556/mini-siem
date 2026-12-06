"""告警静默规则：把「已确认无害」的重复告警挪进静默栏，而不是彻底丢弃。

与规则里 ``suppression.ignore_ips`` 的区别（很容易混淆，这里说明清楚）：

- ``ignore_ips``：**完全丢弃**——不会生成告警文档，事后无法审计「什么时候被忽略过」；
- 本模块：**照常生成告警**，只是打上 ``silenced`` 标记、不进默认列表、不触发通知与响应，
  可以在「静默栏」里查看、统计，并随时**解除**让后续告警恢复正常提醒。

匹配维度刻意做成「规则 + 来源 IP」的组合，这是最贴合真实运维习惯的粒度：

- 只按 IP 静默太粗：把 2.2.2.2 整体放行后，它真的来打你也不会告警；
- 只按规则静默太细：一旦静默「root 远程登录」这条规则，所有 IP 都不再提醒。

因此「2.2.2.2 的 root 远程登录」可以单独静默，而 3.3.3.3 的同类登录照常提醒。

作用域设计：

- ``rule_id``：必填（本例为 root 登录规则）。也支持 ``*`` 表示任意规则。
- ``src_ip``：必填，精确匹配 IPv4/IPv6；也支持 ``host`` 维度与 ``user`` 维度。
- ``expires_at``：可选。不填即长期有效，填了到期自动失效（避免「临时放行」变成永久盲区）。
"""
from __future__ import annotations

import json
import logging
import threading
import uuid
from datetime import datetime, timezone
from typing import Any

logger = logging.getLogger(__name__)

# 静默规则的存储键（系统库 kv）
SILENCE_KV_KEY = "alert_silence_rules"
# 单条规则最多生效的匹配维度数量上限，防止误配置导致过宽匹配
MAX_RULES = 200
# 通配规则 ID：匹配任意规则
ANY_RULE = "*"


class SilenceError(ValueError):
    """静默规则参数非法。"""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_time(value: Any) -> datetime | None:
    """把时间字符串/时间戳解析成带时区的 datetime，无法解析返回 None。"""
    if value in (None, ""):
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    try:
        text = str(value).replace("Z", "+00:00")
        moment = datetime.fromisoformat(text)
    except (TypeError, ValueError):
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


class SilenceStore:
    """静默规则的增删改查与匹配判定。

    规则常驻内存（数量很小），持久化到系统库 kv，重启后自动恢复。
    匹配在告警入库路径上调用，必须足够快——这里全部是字典与集合查表，
    不做正则、不查库。
    """

    def __init__(self, system: Any = None) -> None:
        self.system = system
        self._lock = threading.RLock()
        self._rules: dict[str, dict[str, Any]] = {}
        self._load()

    # ---------------- 持久化 ----------------

    def _load(self) -> None:
        """从系统库恢复规则；内容损坏时记日志并从空集开始。"""
        if self.system is None:
            return
        try:
            raw = self.system.get_value(SILENCE_KV_KEY)
        except Exception as exc:  # noqa: BLE001 - 读取失败不应阻塞启动
            logger.warning("读取静默规则失败：%s", exc)
            return
        if not raw:
            return
        try:
            items = json.loads(raw) if isinstance(raw, str) else raw
        except (TypeError, ValueError) as exc:
            logger.warning("静默规则内容损坏，已忽略：%s", exc)
            return
        if not isinstance(items, list):
            return
        with self._lock:
            for item in items:
                if isinstance(item, dict) and item.get("id"):
                    self._rules[str(item["id"])] = item

    def _persist(self) -> None:
        """把规则写回系统库（失败只记日志，内存态仍然有效）。"""
        if self.system is None:
            return
        try:
            self.system.set_value(SILENCE_KV_KEY, list(self._rules.values()))
        except Exception as exc:  # noqa: BLE001
            logger.warning("持久化静默规则失败：%s", exc)

    # ---------------- CRUD ----------------

    def list(self, include_expired: bool = False) -> list[dict[str, Any]]:
        """列出规则，默认过滤掉已过期的。"""
        now = _now()
        with self._lock:
            items = list(self._rules.values())
        if not include_expired:
            items = [item for item in items if not self._expired(item, now)]
        # 最新的在前，便于确认刚加的那条。
        # created_at 只到微秒，同一批创建时可能相同，因此用单调递增序号做次级排序，
        # 保证「后创建的排前面」这个顺序稳定（否则界面顺序会随机跳动）。
        def sort_key(item: dict[str, Any]) -> tuple[str, int]:
            return (str(item.get("created_at") or ""), int(item.get("seq") or 0))

        return sorted(items, key=sort_key, reverse=True)

    def get(self, silence_id: str) -> dict[str, Any] | None:
        with self._lock:
            return self._rules.get(silence_id)

    def create(
        self,
        *,
        rule_id: str,
        src_ip: str | None = None,
        host: str | None = None,
        user: str | None = None,
        reason: str = "",
        expires_at: Any = None,
        created_by: str = "",
    ) -> dict[str, Any]:
        """新增一条静默规则。

        至少要有 rule_id；匹配维度（src_ip/host/user）至少给一个，
        否则等同于「静默该规则的全部告警」——这种诉求应该直接停用规则，
        而不是建一条静默规则，因此这里拒绝。
        """
        rule_id = str(rule_id or "").strip()
        if not rule_id:
            raise SilenceError("必须指定规则 ID（或使用 * 表示任意规则）")
        src_ip = (src_ip or "").strip() or None
        host = (host or "").strip() or None
        user = (user or "").strip() or None
        if not any((src_ip, host, user)):
            raise SilenceError(
                "至少需要指定一个匹配维度（来源 IP / 主机 / 账号）；"
                "若要静默整条规则的告警，请直接停用该规则"
            )

        expiry = _parse_time(expires_at)
        if expiry is not None and expiry <= _now():
            raise SilenceError("过期时间必须晚于当前时间")

        with self._lock:
            if len(self._rules) >= MAX_RULES:
                raise SilenceError(f"静默规则已达上限 {MAX_RULES} 条，请先清理")
            # 重复规则直接返回已有项，避免同一条件建出多条（否则界面会越来越乱）
            for item in self._rules.values():
                if (
                    item.get("rule_id") == rule_id
                    and item.get("src_ip") == src_ip
                    and item.get("host") == host
                    and item.get("user") == user
                ):
                    return item
            record = {
                "id": uuid.uuid4().hex[:16],
                "seq": len(self._rules) + 1,
                "rule_id": rule_id,
                "src_ip": src_ip,
                "host": host,
                "user": user,
                "reason": (reason or "").strip()[:500],
                "created_at": _now().isoformat(),
                "created_by": created_by,
                "expires_at": expiry.isoformat() if expiry else None,
                "hit_count": 0,
                "last_hit_at": None,
            }
            self._rules[record["id"]] = record
        self._persist()
        logger.info("新增告警静默规则：规则=%s IP=%s 主机=%s 账号=%s",
                    rule_id, src_ip, host, user)
        return record

    def delete(self, silence_id: str) -> bool:
        """删除（解除）一条静默规则，之后的同类告警恢复正常提醒。"""
        with self._lock:
            if self._rules.pop(silence_id, None) is None:
                return False
        self._persist()
        return True

    def record_hit(self, silence_id: str, when: datetime | None = None) -> None:
        """累加命中次数。批量写入，不每条都落库（避免高频告警反复写库）。"""
        with self._lock:
            item = self._rules.get(silence_id)
            if item is None:
                return
            item["hit_count"] = int(item.get("hit_count") or 0) + 1
            item["last_hit_at"] = (when or _now()).isoformat()

    def flush(self) -> None:
        """把命中计数落库（由维护任务或接口在读取后调用）。"""
        self._persist()

    # ---------------- 匹配 ----------------

    @staticmethod
    def _expired(item: dict[str, Any], now: datetime) -> bool:
        expiry = _parse_time(item.get("expires_at"))
        return expiry is not None and expiry <= now

    def match(
        self,
        *,
        rule_id: str | None,
        src_ip: str | None = None,
        host: str | None = None,
        user: str | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any] | None:
        """判断告警是否命中静默规则，命中返回该规则，否则 None。

        多个维度同时配置时要求**全部命中**（AND 语义）：
        「2.2.2.2 + root 登录」比「2.2.2.2 的任何告警」更精确，符合直觉。
        """
        now = now or _now()
        with self._lock:
            for item in self._rules.values():
                if self._expired(item, now):
                    continue
                item_rule = item.get("rule_id")
                if item_rule != ANY_RULE and item_rule != rule_id:
                    continue
                # 每个已配置的维度都必须相等
                if item.get("src_ip") and item["src_ip"] != src_ip:
                    continue
                if item.get("host") and item["host"] != host:
                    continue
                if item.get("user") and item["user"] != user:
                    continue
                return item
        return None

    def stats(self) -> dict[str, Any]:
        """静默规则统计，用于界面展示。"""
        now = _now()
        with self._lock:
            items = list(self._rules.values())
        active = [item for item in items if not self._expired(item, now)]
        return {
            "total": len(items),
            "active": len(active),
            "expired": len(items) - len(active),
            "hits": sum(int(item.get("hit_count") or 0) for item in items),
        }

    def prune_expired(self) -> int:
        """清理过期规则，返回删除数量（由维护任务定期调用）。"""
        now = _now()
        with self._lock:
            expired = [key for key, item in self._rules.items() if self._expired(item, now)]
            for key in expired:
                self._rules.pop(key, None)
        if expired:
            self._persist()
        return len(expired)