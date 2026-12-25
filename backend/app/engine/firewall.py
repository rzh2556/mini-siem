"""防火墙封禁编排（服务端）。

C/S 拆分后，**服务端不再执行任何本机防火墙命令**（没有 nft/iptables/子进程调用）。
封禁/解封统一变成「向对应主机的 Agent 下发指令」：

- 服务端负责：策略配置、指令/记录落库、按主机归属过滤、到期扫描与补发解封指令；
- 客户端（Agent）负责：在**被监控主机本机**执行防火墙动作并回报结果。

职责边界：
- ``request_ban`` 只是把 ``firewall_ban`` 指令排队（或演练模式只记录）；
- ``request_unban`` 下发 ``firewall_unban`` 指令；
- ``record_agent_result`` 把 Agent 回报的结果落到封禁记录里。

封禁记录带 ``hostname`` / ``agent_id``，这样「主机负责人」（operator）可以只看和管理
自己负责主机上的封禁，而不是服务端所在的那台机器。
"""
from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from app.config import settings
from app.models.constants import SEVERITY_ORDER

logger = logging.getLogger(__name__)

# 不真正执行、只做记录的模式（兼容旧配置键 dry_run；现在等价于“只记录指令，不等待 Agent 执行”）
DEFAULT_CONFIG: dict[str, Any] = {
    "enabled": False,
    "min_severity": "high",
    "ban_seconds": 3600,
    "trigger_rules": [],
    "ignore_ips": "",
    "max_active_bans": 500,
    "max_bans_per_hour": 60,
    "dry_run": True,
    # 防火墙实现：auto 表示由 Agent 自行选择第一个可用的实现；
    # 也可指定 nftables / iptables / firewalld / ufw / windows（下发给目标主机的 Agent 执行）
    "provider": "auto",
}

# 可选的防火墙实现（与 Agent 端 FirewallExecutor 的 name 对应）
PROVIDER_CHOICES: tuple[str, ...] = ("auto", "nftables", "iptables", "firewalld", "ufw", "windows")

SEVERITY_CHOICES = tuple(SEVERITY_ORDER)

# 配置在 kv 表中的键名（与旧版本保持一致，升级后原有配置继续生效）
FIREWALL_CONFIG_KEY = "firewall_config"

# 可下发给 Agent 的指令
ALLOWED_ACTIONS: dict[str, str] = {
    "firewall_ban": "封禁来源 IP",
    "firewall_unban": "解封 IP",
}

AGENT_OFFLINE_SECONDS = 90


class FirewallError(RuntimeError):
    """防火墙指令编排失败；消息直接展示给操作人。"""


def _parse_expiry(value: Any) -> str:
    """把 ISO 过期时间变成人类可读文案（空表示永久）。"""
    if not value:
        return "永久"
    try:
        moment = datetime.fromisoformat(str(value))
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        return moment.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except ValueError:
        return str(value)


def format_ban_row(row: dict[str, Any]) -> dict[str, Any]:
    """给接口输出补上人类可读字段。"""
    return {
        **row,
        "dry_run": bool(row.get("dry_run")),
        "expires_at_text": _parse_expiry(row.get("expires_at")),
        "created_at_text": str(row.get("created_at") or "").replace("T", " ")[:19],
    }


def is_internal_ip(ip: str) -> bool:
    """判断是否为内网/回环/保留地址（这些地址不封禁，避免切断管理通道）。"""
    import ipaddress

    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return bool(
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    )


def is_valid_ip(ip: str) -> bool:
    """判断是否为合法 IPv4/IPv6 地址。"""
    import ipaddress

    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def _offline(agent: dict[str, Any] | None) -> bool:
    """Agent 是否离线（超过阈值未心跳）。"""
    if not agent:
        return True
    try:
        last = datetime.fromisoformat(str(agent.get("last_seen")))
        if last.tzinfo is None:
            last = last.replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - last).total_seconds() > AGENT_OFFLINE_SECONDS
    except (TypeError, ValueError):
        return True


class FirewallManager:
    """防火墙封禁编排器：只管指令与记录，不碰本机防火墙。"""

    def __init__(self, system: Any) -> None:
        self.system = system
        self.config = self._load_config()

    # ---------------- 配置 ----------------

    def _load_config(self) -> dict[str, Any]:
        raw = self.system.get_value(FIREWALL_CONFIG_KEY, {}) if self.system else {}
        config = dict(DEFAULT_CONFIG)
        if isinstance(raw, dict):
            config.update({k: v for k, v in raw.items() if k in DEFAULT_CONFIG})
        return config

    def save_config(self, changes: dict[str, Any]) -> dict[str, Any]:
        """增量保存配置并落库。只保留已知字段，避免写入任意键。"""
        allowed = set(DEFAULT_CONFIG)
        if "provider" in changes and changes["provider"] not in PROVIDER_CHOICES:
            raise FirewallError(
                f"不支持的防火墙实现：{changes['provider']}（可选：{' / '.join(PROVIDER_CHOICES)}）"
            )
        for key, value in changes.items():
            if key in allowed and value is not None:
                self.config[key] = value
        if self.system is not None:
            self.system.set_value(FIREWALL_CONFIG_KEY, dict(self.config))
        return dict(self.config)

    def provider_param(self, hostname: str | None = None) -> dict[str, Any]:
        """当前选择下发给 Agent 的防火墙实现参数（auto 表示不限制，由 Agent 自选）。

        优先级：该主机负责人配置的实现（host_firewall_settings）→ 管理员全局默认 provider。
        """
        provider = ""
        if hostname and self.system is not None:
            try:
                provider = str(self.system.get_host_firewall_provider(hostname) or "")
            except Exception:  # noqa: BLE001 - 读取失败回落到全局
                provider = ""
        if not provider or provider == "auto":
            provider = str(self.config.get("provider") or "auto")
        return {"provider": provider} if provider and provider != "auto" else {}

    # ---------------- 状态 ----------------

    async def status(self) -> dict[str, Any]:
        """返回配置、Agent 列表与封禁统计（服务端不再探测本机防火墙）。"""
        agents = self.system.list_agents() if self.system else []
        host_providers: dict[str, str] = {}
        if self.system is not None:
            try:
                host_providers = self.system.host_firewall_providers()
            except Exception:  # noqa: BLE001
                host_providers = {}
        for agent in agents:
            agent["online"] = not _offline(agent)
            agent["host_provider"] = host_providers.get(agent.get("hostname") or "") or "auto"
        active = self.system.active_firewall_bans() if self.system else []
        history = self.system.firewall_ban_history(limit=50) if self.system else []
        return {
            "config": dict(self.config),
            "enabled": bool(self.config.get("enabled")),
            "dry_run": bool(self.config.get("dry_run")),
            "agents": agents,
            "active_bans": active,
            "history": history,
            "available": bool([a for a in agents if a.get("online") and a.get("firewalls")]),
        }

    def providers(self, force: bool = False) -> list[dict[str, Any]]:
        """兼容旧接口：返回各 Agent 的能力摘要（服务端无本机防火墙实现）。"""
        agents = self.system.list_agents() if self.system else []
        return [
            {
                "name": agent["agent_id"],
                "hostname": agent["hostname"],
                "available": bool(agent.get("firewalls")) and not _offline(agent),
                "firewalls": agent.get("firewalls") or [],
                "online": not _offline(agent),
            }
            for agent in agents
        ]

    def active_provider(self) -> Any:
        """服务端不持本机防火墙；始终返回 None（保留方法签名以兼容旧调用）。"""
        return None

    # ---------------- 指令 ----------------

    def _target_agent(self, hostname: str) -> dict[str, Any]:
        """取出该主机注册的 Agent；没有则报错（封禁必须由 Agent 执行）。"""
        agent = self.system.agent_for_host(hostname) if self.system else None
        if not agent:
            raise FirewallError(f"主机 {hostname} 没有注册 Agent，无法下发防火墙指令")
        if _offline(agent):
            raise FirewallError(f"主机 {hostname} 的 Agent 当前离线，无法下发防火墙指令")
        if not agent.get("firewalls"):
            raise FirewallError(f"主机 {hostname} 的 Agent 未探测到可用防火墙")
        return agent

    def _validate_ip(self, ip: str) -> str:
        """校验 IP 是否可封禁，返回规范化后的 IP。"""
        ip = str(ip or "").strip()
        if not is_valid_ip(ip):
            raise FirewallError(f"不是合法的 IP 地址：{ip or '(空)'}")
        if is_internal_ip(ip):
            raise FirewallError(f"{ip} 是内网/回环地址，不封禁（避免切断管理通道）")
        ignore = {
            item.strip()
            for item in str(self.config.get("ignore_ips") or "").split(",")
            if item.strip()
        }
        if ip in ignore:
            raise FirewallError(f"{ip} 在忽略列表中，不封禁")
        return ip

    async def request_ban(
        self,
        hostname: str,
        ip: str,
        *,
        seconds: int | None = None,
        reason: str = "",
        rule_id: str | None = None,
        alert_id: str | None = None,
        operator: str = "manual",
        respect_dry_run: bool = True,
    ) -> dict[str, Any]:
        """向某主机的 Agent 下发封禁指令；返回指令与封禁记录。

        演练模式下不真正排队，只写一条 dry_run 记录（保留原有行为语义）。
        """
        host = str(hostname or "").strip()
        if not host:
            raise FirewallError("缺少主机名：封禁必须指定执行封禁的主机（Agent 所在主机）")
        ip = self._validate_ip(ip)
        dry_run = bool(self.config.get("dry_run")) and respect_dry_run
        ttl = seconds if seconds is not None else int(self.config.get("ban_seconds") or 3600)
        expires_at = (
            (datetime.now(timezone.utc) + timedelta(seconds=ttl)).isoformat() if ttl and ttl > 0 else None
        )
        command: dict[str, Any] | None = None
        agent: dict[str, Any] | None = None
        if not dry_run:
            agent = self._target_agent(host)
            active = self.system.active_firewall_bans(hostname=host)
            if len(active) >= int(self.config.get("max_active_bans") or 500):
                raise FirewallError(f"主机 {host} 当前生效封禁已达上限 {self.config['max_active_bans']} 条")
            if self._banned_recently(host) >= int(self.config.get("max_bans_per_hour") or 60):
                raise FirewallError(f"主机 {host} 最近 1 小时封禁已达上限 {self.config['max_bans_per_hour']} 条")
            command = self.system.enqueue_agent_command(
                agent["agent_id"],
                host,
                "firewall_ban",
                {
                    "ip": ip,
                    "seconds": ttl,
                    "reason": reason or "防火墙封禁",
                    "alert_id": alert_id,
                    **self.provider_param(host),
                },
                operator,
            )
            return {
                "mode": "agent",
                "hostname": host,
                "command_id": command["id"],
                "agent_id": agent["agent_id"],
                "provider": ", ".join(agent.get("firewalls") or []),
                "ip": ip,
                "seconds": ttl,
                "expires_at": expires_at,
                "dry_run": False,
                "status": "queued",
            }
        # 演练：只记录，不发指令
        record = self.system.upsert_firewall_ban(
            ip,
            hostname=host,
            agent_id="",
            command_id="",
            rule_id=rule_id,
            alert_id=alert_id,
            reason=reason or "防火墙封禁（演练）",
            provider="dry-run",
            operator=operator,
            dry_run=True,
            expires_at=expires_at,
        )
        return {
            "mode": "dry_run",
            "hostname": host,
            "ip": ip,
            "dry_run": True,
            "provider": "dry-run",
            "status": "dry_run",
            "expires_at": expires_at,
            "ban_id": record.get("id"),
        }

    async def request_unban(
        self, hostname: str, ip: str, *, reason: str = "", operator: str = "manual"
    ) -> dict[str, Any]:
        """向某主机的 Agent 下发解封指令。"""
        host = str(hostname or "").strip()
        if not host:
            raise FirewallError("缺少主机名：解封必须指定执行解封的主机")
        ip = str(ip or "").strip()
        if not is_valid_ip(ip):
            raise FirewallError(f"不是合法的 IP 地址：{ip or '(空)'}")
        agent = self._target_agent(host)
        command = self.system.enqueue_agent_command(
            agent["agent_id"], host, "firewall_unban",
            {"ip": ip, "reason": reason, **self.provider_param(host)}, operator,
        )
        return {
            "mode": "agent",
            "hostname": host,
            "command_id": command["id"],
            "agent_id": agent["agent_id"],
            "ip": ip,
            "status": "queued",
        }

    async def record_agent_result(self, command: dict[str, Any]) -> None:
        """把 Agent 回报的结果写成封禁记录（成功封禁才记；解封成功后关闭记录）。"""
        action = str(command.get("action") or "")
        params = command.get("params") or {}
        result = command.get("result") or {}
        host = str(command.get("hostname") or "")
        ip = str(params.get("ip") or result.get("ip") or "")
        ok = bool(result.get("ok")) and command.get("status") == "done"
        if action == "firewall_ban" and ok:
            self.system.upsert_firewall_ban(
                ip,
                hostname=host,
                agent_id=str(command.get("agent_id") or ""),
                command_id=str(command.get("id") or ""),
                reason=str(params.get("reason") or ""),
                provider=str(result.get("provider") or ""),
                operator=str(command.get("issued_by") or "agent"),
                dry_run=False,
                expires_at=_parse_ban_expiry(params.get("seconds")),
            )
        elif action == "firewall_unban" and ok:
            self.system.close_firewall_ban(ip, "Agent 解封", hostname=host)

    def _banned_recently(self, hostname: str, window_seconds: int = 3600) -> int:
        """统计某主机窗口内的封禁次数（用于每小时上限）。"""
        since = datetime.now(timezone.utc) - timedelta(seconds=window_seconds)
        rows = self.system.firewall_ban_history(limit=2000, hostname=hostname)
        return sum(1 for row in rows if str(row.get("created_at") or "") >= since.isoformat())

    # ---------------- 告警联动 ----------------

    async def auto_ban_on_alert(
        self, alert: dict[str, Any], rule_id: str, rule_name: str
    ) -> dict[str, Any] | None:
        """实时采集产生新告警时调用：满足策略则向告警主机的 Agent 下发封禁。"""
        if not self.config.get("enabled"):
            return None
        host = str(alert.get("host") or "").strip()
        ip = str(alert.get("src_ip") or "").strip()
        if not host:
            logger.debug("跳过封禁 %s：告警没有主机信息", ip or "(空)")
            return None
        if not is_valid_ip(ip) or is_internal_ip(ip):
            return None
        severity = str(alert.get("severity") or "low").lower()
        if SEVERITY_ORDER.get(severity, 0) < SEVERITY_ORDER.get(
            str(self.config["min_severity"]), 3
        ):
            return None
        trigger = self.config.get("trigger_rules") or []
        if trigger and rule_id not in trigger:
            return None
        reason = f"规则「{rule_name}」命中，来源 IP 自动封禁"
        try:
            result = await self.request_ban(
                host,
                ip,
                reason=reason,
                rule_id=rule_id,
                alert_id=str(alert.get("id") or ""),
                operator="auto",
                respect_dry_run=True,
            )
            logger.info("已向主机 %s 的 Agent 下发自动封禁 %s：%s", host, ip, result.get("status"))
            return result
        except FirewallError as exc:
            logger.warning("自动封禁 %s 失败：%s", ip, exc)
            return None

    # ---------------- 到期扫描 ----------------

    async def sweep(self) -> int:
        """到期解封：对每台主机已到期的封禁记录补发解封指令。"""
        due = self.system.due_firewall_bans() if self.system else []
        handled = 0
        for row in due:
            host = str(row.get("hostname") or "").strip()
            if not host or row.get("dry_run"):
                # 旧的本机记录（无主机）或演练记录：服务端不再执行本机命令，直接关闭本地记录
                self.system.close_firewall_ban(row["ip"], "已过期（服务端无本机防火墙）", hostname=host or None)
                handled += 1
                continue
            try:
                agent = self.system.agent_for_host(host)
                if agent and not _offline(agent):
                    self.system.enqueue_agent_command(
                        agent["agent_id"], host, "firewall_unban",
                        {"ip": row["ip"], "reason": "到期自动解封"}, "auto-expiry",
                    )
                    handled += 1
                else:
                    logger.warning("到期解封 %s@%s 延迟：Agent 离线", row["ip"], host)
            except Exception as exc:  # noqa: BLE001 - 单条失败不影响其它
                logger.warning("到期解封 %s 失败：%s", row.get("ip"), exc)
        return handled


def _parse_ban_expiry(seconds: Any) -> str | None:
    """根据封禁秒数算出过期时间（<=0 表示永久）。"""
    try:
        ttl = int(seconds)
    except (TypeError, ValueError):
        ttl = 3600
    if ttl <= 0:
        return None
    return (datetime.now(timezone.utc) + timedelta(seconds=ttl)).isoformat()


# 兼容旧引用的辅助函数（服务端不再执行任何本机命令）
def _process_user() -> str:
    return "server"


__all__ = [
    "FirewallManager",
    "FirewallError",
    "format_ban_row",
    "is_internal_ip",
    "is_valid_ip",
    "ALLOWED_ACTIONS",
    "SEVERITY_CHOICES",
    "AGENT_OFFLINE_SECONDS",
]
