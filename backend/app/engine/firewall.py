"""主机防火墙联动：自动探测本机防火墙，把攻击源 IP 拉黑（可自动解封）。

适用范围：**只对实时采集（Agent 上报）产生的告警生效**。网页 / API 上传的历史
日志不会触发封禁——离线分析的数据并不代表正在发生的攻击，误封的代价太高。

安全约束（全部在服务端强制执行，不依赖前端）：

* 内网 / 回环 / 链路本地地址永不封禁（避免把运维自己的管理通道切掉）；
* 支持额外的忽略 IP 列表、等级门槛、触发规则白名单、活跃封禁上限与每小时上限；
* 默认 ``enabled=False`` 且 ``dry_run=True``：先演练、确认无误再真正下发；
* 所有命令都以参数数组执行（不经 shell），IP 一律先经 ``ipaddress`` 校验，
  杜绝命令注入；
* 权限不足时给出可操作的中文提示，而不是静默失败。
"""
from __future__ import annotations

import asyncio
import ctypes
import getpass
import ipaddress
import logging
import os
import platform
import re
import shutil
import subprocess
import time
from datetime import datetime, timedelta, timezone
from typing import Any

from app.models.constants import SEVERITY_ORDER
from app.utils.net import is_internal_ip, is_valid_ip

logger = logging.getLogger(__name__)

FIREWALL_CONFIG_KEY = "firewall_config"

COMMAND_TIMEOUT = 10
IPTABLES_CHAIN = "MINISIEM_BAN"
IPTABLES_DOCKER_CHAIN = "DOCKER-USER"
NFT_TABLE = "minisiem"
NFT_SET = "banned"
NFT_SET_V6 = "banned6"
WIN_RULE_PREFIX = "MiniSIEM-Ban-"

PERMISSION_HINTS = (
    "permission denied",
    "must be root",
    "operation not permitted",
    "you need to be root",
    "not permitted",
    "requires root",
)

# 自动封禁的默认策略：默认关闭 + 演练模式，避免装上就误封
DEFAULT_CONFIG: dict[str, Any] = {
    "enabled": False,
    "provider": "auto",
    "dry_run": True,
    "min_severity": "high",
    "ban_seconds": 3600,
    "trigger_rules": [],
    "ignore_ips": "",
    "max_active_bans": 500,
    "max_bans_per_hour": 60,
}

# 可选的严重度门槛（由统一的 SEVERITY_ORDER 推导，避免再手抄一份）
SEVERITY_CHOICES = tuple(SEVERITY_ORDER)


class FirewallError(RuntimeError):
    """防火墙操作失败；消息直接展示给管理员。"""


def _run(argv: list[str], input_text: str | None = None, timeout: int = COMMAND_TIMEOUT) -> str:
    """执行一条防火墙命令并返回 stdout；失败抛出带中文说明的 FirewallError。"""
    try:
        completed = subprocess.run(  # noqa: S603 - 参数为固定数组，不经过 shell
            argv,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            input=input_text,
            check=False,
        )
    except FileNotFoundError as exc:
        raise FirewallError(f"未找到命令 {argv[0]}，请确认已安装对应的防火墙工具") from exc
    except subprocess.TimeoutExpired as exc:
        raise FirewallError(f"命令执行超时（{timeout} 秒）：{' '.join(argv[:2])}") from exc
    except OSError as exc:
        raise FirewallError(f"命令无法执行：{exc}") from exc
    if completed.returncode != 0:
        detail = _sanitize((completed.stderr or completed.stdout or "").strip())
        lowered = detail.lower()
        logger.warning(
            "防火墙命令失败：%s（退出码 %s）%s",
            " ".join(argv),
            completed.returncode,
            f"：{detail}" if detail else "（无错误输出）",
        )
        if any(hint in lowered for hint in PERMISSION_HINTS):
            raise FirewallError(
                "权限不足：封禁需要 root 或 CAP_NET_ADMIN 权限。"
                "裸机部署请给 systemd 单元加 AmbientCapabilities=CAP_NET_ADMIN 后 "
                "systemctl daemon-reload && systemctl restart mini-siem（见 README）"
            )
        raise FirewallError(
            f"{' '.join(argv[:3])} 执行失败（退出码 {completed.returncode}）："
            f"{detail[:300] or '没有错误输出，请手动执行该命令确认原因'}"
        )
    return completed.stdout or ""


def _sanitize(text: str) -> str:
    """压缩多余空白，便于展示在界面上。"""
    return " ".join(text.split())


def _try_run(argv: list[str]) -> bool:
    """执行一条命令，只看是否成功（用于幂等检查与“本来就不存在”的场景）。"""
    try:
        _run(argv)
    except FirewallError:
        return False
    return True


class FirewallProvider:
    """防火墙实现基类：只关心「封一个 IP / 解一个 IP」。"""

    name = ""
    label = ""
    priority = 100
    # 对应命令名：用于区分「没装」和「装了但当前身份用不了」
    BINARY = ""

    @classmethod
    def available(cls) -> bool:
        """本机是否具备该防火墙。"""
        return False

    @classmethod
    def probe(cls) -> tuple[bool, str]:
        """尝试一条只读命令，确认当前进程真的能操作该防火墙。

        返回 (是否可用, 不可用原因)。`available()` 只看命令是否存在，
        权限不足时命令依然存在，所以封禁会在真正下发时才失败 —— 这里提前暴露。
        """
        command = cls.PROBE_COMMAND
        if not command:
            return cls.available(), ""
        try:
            _run(list(command))
        except FirewallError as exc:
            return False, _sanitize(str(exc))[:160]
        return True, ""

    PROBE_COMMAND: tuple[str, ...] = ()

    def describe(self) -> str:
        """返回一段用于界面展示的实现说明。"""
        return self.label

    def ensure(self) -> None:
        """首次下发前的准备工作（建链 / 建表），默认无需处理。"""

    def ban(self, ip: str) -> None:
        """封禁一个 IP，失败抛 FirewallError。"""
        raise NotImplementedError

    def unban(self, ip: str) -> None:
        """解封一个 IP；对“本来就不存在”应视为成功。"""
        raise NotImplementedError

    def list_banned(self) -> list[str]:
        """列出防火墙里实际存在的封禁 IP（用于核对，失败返回空列表）。"""
        return []

    def drop_stats(self) -> tuple[int, int] | None:
        """返回 (已丢弃包数, 字节数)；实现不支持计数时返回 None。"""
        return None


class FirewalldProvider(FirewallProvider):
    """firewalld（CentOS / RHEL / Fedora 默认）。"""

    name = "firewalld"
    label = "firewalld"
    BINARY = "firewall-cmd"
    priority = 10
    PROBE_COMMAND = ("firewall-cmd", "--list-all")

    @classmethod
    def available(cls) -> bool:
        if not shutil.which("firewall-cmd"):
            return False
        completed = subprocess.run(  # noqa: S603
            ["firewall-cmd", "--state"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=COMMAND_TIMEOUT,
            check=False,
        )
        return completed.returncode == 0 and "running" in (completed.stdout or "").lower()

    @staticmethod
    def _rule(ip: str) -> str:
        return f'rule family="ipv4" source address="{ip}" reject'

    def describe(self) -> str:
        return "firewalld 富规则（runtime + permanent）"

    def ban(self, ip: str) -> None:
        rule = self._rule(ip)
        _run(["firewall-cmd", f"--add-rich-rule={rule}"])
        _run(["firewall-cmd", "--permanent", f"--add-rich-rule={rule}"])

    def unban(self, ip: str) -> None:
        rule = self._rule(ip)
        _try_run(["firewall-cmd", f"--remove-rich-rule={rule}"])
        _try_run(["firewall-cmd", "--permanent", f"--remove-rich-rule={rule}"])

    def list_banned(self) -> list[str]:
        try:
            output = _run(["firewall-cmd", "--list-rich-rules"])
        except FirewallError:
            return []
        return _extract_addresses(output)


class UfwProvider(FirewallProvider):
    """ufw（Ubuntu / Debian 默认）。"""

    name = "ufw"
    label = "ufw"
    BINARY = "ufw"
    priority = 20
    PROBE_COMMAND = ("ufw", "status")

    @classmethod
    def available(cls) -> bool:
        if not shutil.which("ufw"):
            return False
        completed = subprocess.run(  # noqa: S603
            ["ufw", "status"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=COMMAND_TIMEOUT,
            check=False,
        )
        return completed.returncode == 0

    def describe(self) -> str:
        return "ufw 拒绝规则（插到第 1 条）"

    def ban(self, ip: str) -> None:
        _run(["ufw", "insert", "1", "deny", "from", ip, "to", "any", "comment", "MiniSIEM auto ban"])

    def unban(self, ip: str) -> None:
        _try_run(["ufw", "delete", "deny", "from", ip, "to", "any"])

    def list_banned(self) -> list[str]:
        try:
            output = _run(["ufw", "status"])
        except FirewallError:
            return []
        found: list[str] = []
        for line in output.splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "DENY" and "IN" in parts:
                for token in parts:
                    if is_valid_ip(token.split("/")[0]):
                        found.append(token)
                        break
        return found


class NftProvider(FirewallProvider):
    """nftables：用一个独立 table + 集合，避免逐条规则膨胀。"""

    name = "nftables"
    label = "nftables"
    BINARY = "nft"
    priority = 30
    PROBE_COMMAND = ("nft", "list", "ruleset")

    @classmethod
    def available(cls) -> bool:
        return shutil.which("nft") is not None

    def describe(self) -> str:
        return f"nftables 集合 inet {NFT_TABLE} / {NFT_SET}、{NFT_SET_V6}"

    def _table_exists(self) -> bool:
        return _try_run(["nft", "list", "table", "inet", NFT_TABLE])

    def _add(self, args: list[str]) -> None:
        """执行一条 nft 命令；对象已存在（File exists）视为成功。"""
        try:
            _run(["nft", *args])
        except FirewallError as exc:
            text = str(exc).lower()
            if "exist" in text or "file exists" in text:
                return
            raise

    def ensure(self) -> None:
        """幂等地准备好 table / 两个集合 / input+forward 链与 drop 规则。"""
        self._add(["add", "table", "inet", NFT_TABLE])
        self._add(["add", "set", "inet", NFT_TABLE, NFT_SET, "{", "type", "ipv4_addr;", "}"])
        self._add(["add", "set", "inet", NFT_TABLE, NFT_SET_V6, "{", "type", "ipv6_addr;", "}"])
        # input：命中本机服务；forward：命中 Docker 等端口映射/转发的流量。
        # 只挂 input 时，被封 IP 仍能访问 docker publish 出来的端口，所以必须同时挂 forward。
        # 优先级用命名值 mangle（-150）：早于 Docker / firewalld 的 filter(0) 链，
        # 又避免把负数直接写在命令行里被 nft 当成选项。
        self._add_chain("input", "0")
        self._add_chain("forward", "mangle")
        for chain in ("input", "forward"):
            # 老版本下发的规则没有 counter，先删除再按新格式重建，界面才能看到拦截计数
            self._migrate_rule(chain)
            rules = self._list_chain(chain)
            if f"@{NFT_SET}" not in rules:
                self._add(
                    [
                        "add",
                        "rule",
                        "inet",
                        NFT_TABLE,
                        chain,
                        "ip",
                        "saddr",
                        f"@{NFT_SET}",
                        "counter",
                        "drop",
                    ]
                )
            if f"@{NFT_SET_V6}" not in rules:
                self._add(
                    [
                        "add",
                        "rule",
                        "inet",
                        NFT_TABLE,
                        chain,
                        "ip6",
                        "saddr",
                        f"@{NFT_SET_V6}",
                        "counter",
                        "drop",
                    ]
                )

    def _migrate_rule(self, chain: str) -> None:
        """把缺少 counter 的旧 drop 规则替换掉（幂等：没有旧规则时什么都不做）。"""
        rules = self._list_chain(chain)
        if not rules:
            return
        for line in rules.splitlines():
            if f"@{NFT_SET}" not in line or "counter" in line:
                continue
            match = re.search(r"#\s*handle\s+(\d+)", line)
            if not match:
                continue
            if not _try_run(
                ["nft", "delete", "rule", "inet", NFT_TABLE, chain, "handle", match.group(1)]
            ):
                logger.warning("升级封禁规则失败：无法删除 %s 链上的旧规则 %s", chain, line.strip())

    def drop_stats(self) -> tuple[int, int] | None:
        """统计两条链上 drop 规则累计丢弃的包数与字节数。"""
        packets = 0
        bytes_total = 0
        found = False
        for chain in ("input", "forward"):
            rules = self._list_chain(chain)
            if not rules:
                continue
            found = True
            for line in rules.splitlines():
                if f"@{NFT_SET}" not in line:
                    continue
                match = re.search(r"counter packets (\d+) bytes (\d+)", line)
                if match:
                    packets += int(match.group(1))
                    bytes_total += int(match.group(2))
        return (packets, bytes_total) if found else None

    def _add_chain(self, name: str, priority: str) -> None:
        """创建基础链；已存在时 nft 会报 File exists，由 _add 吞掉。"""
        self._add(
            [
                "add",
                "chain",
                "inet",
                NFT_TABLE,
                name,
                "{",
                "type",
                "filter",
                "hook",
                name,
                "priority",
                f"{priority};",
                "policy",
                "accept;",
                "}",
            ]
        )

    def _list_chain(self, name: str = "input") -> str:
        try:
            return _run(["nft", "list", "chain", "inet", NFT_TABLE, name])
        except FirewallError:
            return ""

    @staticmethod
    def _set_for(ip: str) -> str:
        return NFT_SET_V6 if ":" in ip else NFT_SET

    def ban(self, ip: str) -> None:
        self.ensure()
        target = self._set_for(ip)
        try:
            _run(["nft", "add", "element", "inet", NFT_TABLE, target, "{", ip, "}"])
        except FirewallError as exc:
            # 集合里已存在同 IP 时 nft 会报 File exists，视为成功
            if "exist" not in str(exc).lower():
                raise

    def unban(self, ip: str) -> None:
        if not self._table_exists():
            return
        target = self._set_for(ip)
        try:
            _run(["nft", "delete", "element", "inet", NFT_TABLE, target, "{", ip, "}"])
        except FirewallError as exc:
            lowered = str(exc).lower()
            if "no such" not in lowered and "does not exist" not in lowered:
                logger.debug("nft 解封 %s 失败：%s", ip, exc)

    def list_banned(self) -> list[str]:
        found: list[str] = []
        for name in (NFT_SET, NFT_SET_V6):
            try:
                output = _run(["nft", "list", "set", "inet", NFT_TABLE, name])
            except FirewallError:
                continue
            found.extend(_extract_addresses(output))
        return found


class IptablesProvider(FirewallProvider):
    """iptables：独立的 MINISIEM_BAN 链，挂在 INPUT 最前面。"""

    name = "iptables"
    label = "iptables"
    BINARY = "iptables"
    priority = 40
    PROBE_COMMAND = ("iptables", "-S")

    @classmethod
    def available(cls) -> bool:
        return shutil.which("iptables") is not None

    def describe(self) -> str:
        return f"iptables 自定义链 {IPTABLES_CHAIN}（INPUT 第一跳）"

    def _chain_exists(self) -> bool:
        return _try_run(["iptables", "-S", IPTABLES_CHAIN])

    def ensure(self) -> None:
        if not self._chain_exists():
            _run(["iptables", "-N", IPTABLES_CHAIN])
        if not _try_run(["iptables", "-C", "INPUT", "-j", IPTABLES_CHAIN]):
            _run(["iptables", "-I", "INPUT", "1", "-j", IPTABLES_CHAIN])
        # Docker 发布的端口走 FORWARD 而不是 INPUT，只挂 INPUT 拦不住这类流量；
        # DOCKER-USER 是 Docker 留给用户的自定义链，存在时把本链接进去。
        if _try_run(["iptables", "-S", IPTABLES_DOCKER_CHAIN]):
            if not _try_run(["iptables", "-C", IPTABLES_DOCKER_CHAIN, "-j", IPTABLES_CHAIN]):
                _run(["iptables", "-I", IPTABLES_DOCKER_CHAIN, "1", "-j", IPTABLES_CHAIN])

    def ban(self, ip: str) -> None:
        self.ensure()
        if _try_run(["iptables", "-C", IPTABLES_CHAIN, "-s", ip, "-j", "DROP"]):
            return
        _run(["iptables", "-A", IPTABLES_CHAIN, "-s", ip, "-j", "DROP"])

    def unban(self, ip: str) -> None:
        if not self._chain_exists():
            return
        # 同 IP 可能因为历史原因存在多条重复规则，循环清干净
        for _ in range(8):
            if not _try_run(["iptables", "-C", IPTABLES_CHAIN, "-s", ip, "-j", "DROP"]):
                return
            if not _try_run(["iptables", "-D", IPTABLES_CHAIN, "-s", ip, "-j", "DROP"]):
                return

    def list_banned(self) -> list[str]:
        try:
            output = _run(["iptables", "-S", IPTABLES_CHAIN])
        except FirewallError:
            return []
        return _extract_addresses(output)


class WindowsFirewallProvider(FirewallProvider):
    """Windows 防火墙（netsh advfirewall），被封 IP 对应一条入站阻断规则。"""

    name = "windows"
    label = "Windows 防火墙"
    BINARY = "netsh"
    priority = 5
    PROBE_COMMAND = ("netsh", "advfirewall", "show", "allprofiles", "state")

    @classmethod
    def available(cls) -> bool:
        return os.name == "nt" and shutil.which("netsh") is not None

    def describe(self) -> str:
        return f"netsh advfirewall 入站阻断规则（{WIN_RULE_PREFIX}<ip>）"

    @staticmethod
    def _rule_name(ip: str) -> str:
        return f"{WIN_RULE_PREFIX}{ip}"

    def ban(self, ip: str) -> None:
        _run(
            [
                "netsh",
                "advfirewall",
                "firewall",
                "add",
                "rule",
                f"name={self._rule_name(ip)}",
                "dir=in",
                "action=block",
                f"remoteip={ip}",
            ]
        )

    def unban(self, ip: str) -> None:
        _try_run(
            [
                "netsh",
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                f"name={self._rule_name(ip)}",
            ]
        )


def _extract_addresses(output: str) -> list[str]:
    """从各防火墙命令输出里提取合法 IP（尽力而为，供界面核对）。"""
    found: set[str] = set()
    for token in output.replace(",", " ").replace('"', " ").replace("{", " ").replace("}", " ").split():
        candidate = token.split("/")[0]
        if is_valid_ip(candidate):
            found.add(candidate)
    return sorted(found)


PROVIDER_CLASSES: tuple[type[FirewallProvider], ...] = (
    WindowsFirewallProvider,
    FirewalldProvider,
    UfwProvider,
    NftProvider,
    IptablesProvider,
)

PROVIDER_BY_NAME = {cls.name: cls for cls in PROVIDER_CLASSES}


def detect_providers() -> list[dict[str, Any]]:
    """探测本机可用的防火墙，返回按优先级排序的列表。

    除了检查命令是否存在，还会执行一条只读命令确认当前进程真的有权限操作，
    否则「探测到 nftables」但封禁时才发现没权限，用户只能看到一条失败记录。
    """
    result: list[dict[str, Any]] = []
    for cls in sorted(PROVIDER_CLASSES, key=lambda item: item.priority):
        try:
            available = cls.available()
        except (OSError, subprocess.SubprocessError, FirewallError):
            # FirewallError 也要吞：命令超时/无权限同样是“不可用”，
            # 探测阶段抛出去会让整个防火墙页直接 500。
            available = False
        note = cls().describe()
        if not available and cls.BINARY and shutil.which(cls.BINARY):
            # 命令在，但状态查询失败：多半是权限不足，或防火墙服务没在运行
            note = (
                f"{note}；已安装但当前进程无法使用（{cls.BINARY} 需要 root 权限，"
                "或对应防火墙服务未运行）"
            )
        if available:
            try:
                ok, reason = cls.probe()
            except (OSError, subprocess.SubprocessError, FirewallError) as exc:  # pragma: no cover - 环境异常
                ok, reason = False, str(exc)
            if not ok:
                available = False
                note = f"{note}；但当前进程无法操作（{reason}），请检查 CAP_NET_ADMIN 权限"
        result.append(
            {
                "name": cls.name,
                "label": cls.label,
                "available": available,
                "installed": bool(cls.BINARY and shutil.which(cls.BINARY)),
                "probe": " ".join(cls.PROBE_COMMAND) if cls.PROBE_COMMAND else "",
                "note": note,
            }
        )
    return result


def _clamp_config(raw: Any) -> dict[str, Any]:
    """把外部输入钳制成合法配置，未知键直接丢弃。"""
    data = dict(DEFAULT_CONFIG)
    if not isinstance(raw, dict):
        return data
    if "enabled" in raw:
        data["enabled"] = bool(raw["enabled"])
    if "dry_run" in raw:
        data["dry_run"] = bool(raw["dry_run"])
    provider = str(raw.get("provider", data["provider"]) or "auto").strip().lower()
    data["provider"] = provider if provider == "auto" or provider in PROVIDER_BY_NAME else "auto"
    severity = str(raw.get("min_severity", data["min_severity"]) or "high").strip().lower()
    data["min_severity"] = severity if severity in SEVERITY_CHOICES else "high"
    try:
        data["ban_seconds"] = max(60, min(int(raw.get("ban_seconds", data["ban_seconds"])), 30 * 24 * 3600))
    except (TypeError, ValueError):
        pass
    try:
        data["max_active_bans"] = max(1, min(int(raw.get("max_active_bans", data["max_active_bans"])), 10000))
    except (TypeError, ValueError):
        pass
    try:
        data["max_bans_per_hour"] = max(1, min(int(raw.get("max_bans_per_hour", data["max_bans_per_hour"])), 6000))
    except (TypeError, ValueError):
        pass
    rules = raw.get("trigger_rules", data["trigger_rules"])
    if isinstance(rules, str):
        rules = [item.strip() for item in rules.split(",")]
    if isinstance(rules, (list, tuple)):
        data["trigger_rules"] = sorted({str(item).strip() for item in rules if str(item).strip()})[:200]
    ignore = raw.get("ignore_ips", data["ignore_ips"])
    if isinstance(ignore, (list, tuple)):
        ignore = ",".join(str(item).strip() for item in ignore if str(item).strip())
    data["ignore_ips"] = str(ignore or "").strip()[:2000]
    return data


class FirewallManager:
    """封禁策略的执行者：判定要不要封、真正下发命令、记录与到期解封。"""

    def __init__(self, system: Any, storage: Any = None) -> None:
        """读取持久化配置；system 为 SystemStore。"""
        self.system = system
        self.config = _clamp_config(system.get_value(FIREWALL_CONFIG_KEY, {}))
        self._lock = asyncio.Lock()
        self._provider: FirewallProvider | None = None
        self._provider_key = ""
        self._ensured_key = ""
        self._detected: list[dict[str, Any]] | None = None
        self._detected_at = 0.0
        self._detect_ttl = 30.0
        self.last_error = ""
        self.last_action_at = ""

    # ---------------- 配置 ----------------

    def save_config(self, changes: dict[str, Any]) -> dict[str, Any]:
        """合并并持久化配置，返回最新配置。"""
        merged = {**self.config, **(changes or {})}
        self.config = _clamp_config(merged)
        self.system.set_value(FIREWALL_CONFIG_KEY, self.config)
        self._provider = None
        self._provider_key = ""
        return dict(self.config)

    def providers(self, force: bool = False) -> list[dict[str, Any]]:
        """探测可用防火墙（带 30 秒缓存，避免每次开页面都跑命令）。"""
        now = time.monotonic()
        if force or self._detected is None or now - self._detected_at > self._detect_ttl:
            self._detected = detect_providers()
            self._detected_at = now
        return list(self._detected)

    def active_provider(self) -> FirewallProvider | None:
        """按配置解析出要用的防火墙实现；不可用时返回 None。"""
        name = self.config.get("provider") or "auto"
        available = [item for item in self.providers() if item["available"]]
        if not available:
            return None
        chosen = available[0]["name"] if name == "auto" else name
        if chosen not in {item["name"] for item in available}:
            return None
        if self._provider_key != chosen:
            self._provider = PROVIDER_BY_NAME[chosen]()
            self._provider_key = chosen
        return self._provider

    async def _provider_async(self) -> FirewallProvider | None:
        """在线程里解析可用防火墙。

        ``active_provider()`` 首次调用会执行 ``detect_providers()``，内部是对每个
        provider 跑外部命令（firewall-cmd/ufw/nft/iptables -L），单个命令超时 10 秒。
        直接在协程里调用会把事件循环卡住，接口读超时、健康检查失败。
        """
        return await asyncio.to_thread(self.active_provider)

    # ---------------- 封禁 / 解封 ----------------

    def _allow(self, ip: str) -> str:
        """校验 IP 是否允许封禁，返回拒绝原因（空串表示允许）。"""
        if not is_valid_ip(ip):
            return "不是合法 IP 地址"
        if is_internal_ip(ip):
            return "内网/回环地址不封禁"
        ignore = {item.strip() for item in str(self.config.get("ignore_ips") or "").split(",") if item.strip()}
        if ip in ignore:
            return "在忽略列表中"
        return ""

    def _banned_recently(self, window_seconds: int = 3600) -> int:
        """统计窗口内的自动封禁次数（用于每小时上限）。"""
        since = datetime.now(timezone.utc) - timedelta(seconds=window_seconds)
        rows = self.system.firewall_ban_history(limit=2000)
        return sum(
            1
            for row in rows
            if row.get("operator") == "auto"
            and str(row.get("created_at") or "") >= since.isoformat()
        )

    async def ban(
        self,
        ip: str,
        *,
        seconds: int | None = None,
        reason: str = "",
        rule_id: str | None = None,
        alert_id: str | None = None,
        operator: str = "manual",
        respect_dry_run: bool = True,
        check_limits: bool = False,
    ) -> dict[str, Any]:
        """封禁一个 IP，返回执行结果（含 dry_run 标记与失败原因）。"""
        refused = self._allow(ip)
        if refused:
            # 手动封禁与自动封禁都走同一条校验：内网/回环/忽略列表里的地址永不下发
            raise FirewallError(f"{ip} 不允许封禁：{refused}")
        provider = await self._provider_async()
        if provider is None:
            raise FirewallError("未探测到可用的防火墙，请先安装 firewalld/ufw/nftables/iptables 之一")

        active = self.system.active_firewall_bans()
        if check_limits:
            if len(active) >= int(self.config["max_active_bans"]):
                raise FirewallError(f"当前生效封禁已达上限 {self.config['max_active_bans']} 条，本条跳过")
            if self._banned_recently() >= int(self.config["max_bans_per_hour"]):
                raise FirewallError(f"最近 1 小时自动封禁已达上限 {self.config['max_bans_per_hour']} 条，本条跳过")

        dry_run = bool(self.config.get("dry_run")) and respect_dry_run
        ttl = seconds if seconds is not None else int(self.config.get("ban_seconds") or 3600)
        expires_at = (
            (datetime.now(timezone.utc) + timedelta(seconds=ttl)).isoformat() if ttl > 0 else None
        )

        applied_error = ""
        if dry_run:
            logger.info("[演练] 本应封禁 %s（%s）", ip, reason or "策略命中")
        else:
            async with self._lock:
                try:
                    await asyncio.to_thread(provider.ban, ip)
                except FirewallError as exc:
                    applied_error = str(exc)
                    self.last_error = applied_error
                    logger.error("封禁 %s 失败：%s", ip, exc)

        record = self.system.upsert_firewall_ban(
            ip,
            rule_id=rule_id,
            alert_id=alert_id,
            reason=reason[:500],
            provider=provider.name,
            operator=operator,
            dry_run=dry_run,
            expires_at=expires_at,
        )
        if not applied_error:
            self.last_error = ""
            self.last_action_at = datetime.now(timezone.utc).isoformat()
        return {
            **record,
            "provider": provider.name,
            "dry_run": dry_run,
            "expires_at": expires_at,
            "error": applied_error,
        }

    async def unban(self, ip: str, *, reason: str = "手动解封") -> bool:
        """解封一个 IP；防火墙里不存在时也算成功。"""
        if not is_valid_ip(ip):
            raise FirewallError("不是合法 IP 地址")
        provider = await self._provider_async()
        if provider is None:
            raise FirewallError("未探测到可用的防火墙，无法解封")
        async with self._lock:
            try:
                await asyncio.to_thread(provider.unban, ip)
            except FirewallError as exc:
                self.last_error = str(exc)
                raise
        closed = self.system.close_firewall_ban(ip, reason)
        return closed > 0

    async def sweep(self) -> int:
        """解封所有已到期的记录，并核对封禁是否仍在防火墙里，返回到期处理条数。"""
        handled = await self._sweep_expired()
        await self._reconcile()
        return handled

    async def _reconcile(self) -> None:
        """核对数据库里生效中的封禁是否仍存在于防火墙中，丢了就重新下发。

        原因：firewalld 的 FlushAllOnReload 默认开启，reload/restart 会清掉整个
        nft 规则集（包括我们自己的 table），此时数据库仍显示“生效中”但实际没拦住。
        """
        provider = await self._provider_async()
        if provider is None:
            return
        active = [row for row in self.system.active_firewall_bans() if not row.get("dry_run")]
        if not active:
            return
        async with self._lock:
            # 每个 provider 首次核对时先补齐链与规则：升级后旧实例只有 input 链，
            # 靠这一步把 forward / DOCKER-USER 补齐，不必等下一次新封禁。
            if self._ensured_key != provider.name:
                try:
                    await asyncio.to_thread(provider.ensure)
                    self._ensured_key = provider.name
                except (FirewallError, OSError) as exc:
                    logger.debug("准备防火墙规则失败：%s", exc)
            try:
                present = set(await asyncio.to_thread(provider.list_banned))
            except (FirewallError, OSError) as exc:
                logger.debug("读取防火墙现有封禁失败：%s", exc)
                return
            missing = [row for row in active if str(row.get("ip") or "") not in present]
            if not missing:
                return
            logger.warning(
                "防火墙中缺失 %s 条生效中的封禁（可能是防火墙重载/规则被清空），正在重新下发",
                len(missing),
            )
            for row in missing:
                ip = str(row.get("ip") or "")
                if not is_valid_ip(ip):
                    continue
                try:
                    await asyncio.to_thread(provider.ensure)
                    await asyncio.to_thread(provider.ban, ip)
                    logger.info("已重新下发封禁 %s", ip)
                except (FirewallError, OSError) as exc:
                    logger.warning("重新下发封禁 %s 失败：%s", ip, exc)

    async def _sweep_expired(self) -> int:
        """解封所有已到期的记录，返回处理条数。"""
        due = self.system.due_firewall_bans()
        if not due:
            return 0
        handled = 0
        for row in due:
            ip = str(row.get("ip") or "")
            if not ip:
                continue
            if row.get("dry_run"):
                # 演练模式没有真正下发，直接标记结束
                self.system.close_firewall_ban(ip, "演练模式到期")
                handled += 1
                continue
            try:
                await self.unban(ip, reason="到期自动解封")
                handled += 1
            except FirewallError as exc:
                logger.warning("到期解封 %s 失败：%s", ip, exc)
        return handled

    # ---------------- 与告警联动 ----------------

    async def auto_ban_on_alert(
        self, alert: dict[str, Any], rule_id: str, rule_name: str
    ) -> None:
        """实时采集产生新告警时调用：满足策略则封禁来源 IP。

        命名为 ``auto_ban_on_alert`` 而不是 ``handle_alert``：告警处理的入口是
        ``IngestPipeline._handle_hit``，这里只是它派生出的一个动作，同名容易混淆。
        """
        if not self.config.get("enabled"):
            return
        ip = str(alert.get("src_ip") or "").strip()
        refused = self._allow(ip)
        if refused:
            logger.debug("跳过封禁 %s：%s", ip or "(空)", refused)
            return
        severity = str(alert.get("severity") or "low").lower()
        if SEVERITY_ORDER.get(severity, 0) < SEVERITY_ORDER.get(str(self.config["min_severity"]), 3):
            return
        trigger = self.config.get("trigger_rules") or []
        if trigger and rule_id not in trigger:
            return
        reason = f"规则「{rule_name}」命中，来源 IP 自动封禁"
        try:
            result = await self.ban(
                ip,
                reason=reason,
                rule_id=rule_id,
                alert_id=str(alert.get("id") or ""),
                operator="auto",
                respect_dry_run=True,
                check_limits=True,
            )
            logger.info(
                "已%s封禁 %s（%s 秒），原因：%s",
                "演练" if result.get("dry_run") else "",
                ip,
                self.config.get("ban_seconds"),
                reason,
            )
        except FirewallError as exc:
            logger.warning("自动封禁 %s 失败：%s", ip, exc)

    async def status(self) -> dict[str, Any]:
        """汇总配置、探测结果与当前封禁，供系统设置页展示。"""
        # 探测（跑外部命令）与计数读取（nft list set）都放到线程里，
        # 否则打开系统设置页期间整个服务会失去响应。
        providers = await asyncio.to_thread(self.providers)
        available = [item for item in providers if item["available"]]
        provider = await self._provider_async()
        active = self.system.active_firewall_bans()
        stats: tuple[int, int] | None = None
        if provider is not None:
            try:
                stats = await asyncio.to_thread(provider.drop_stats)
            except FirewallError as exc:
                logger.debug("读取封禁计数失败：%s", exc)
        return {
            "config": dict(self.config),
            "providers": providers,
            "available": [item["name"] for item in available],
            "provider": provider.name if provider else "",
            "provider_label": provider.label if provider else "",
            "active_bans": active,
            "active_count": len(active),
            "auto_bans_total": self.system.count_firewall_bans("auto"),
            "last_error": self.last_error,
            "last_action_at": self.last_action_at,
            "process_user": _process_user(),
            "is_root": _is_root(),
            "platform": platform.platform(),
            "blocked_packets": stats[0] if stats else 0,
            "blocked_bytes": stats[1] if stats else 0,
            "blocked_supported": stats is not None,
        }

    async def realtime_ready(self) -> bool:
        """实时采集是否具备封禁能力（供界面提示）。"""
        if not self.config.get("enabled"):
            return False
        return await self._provider_async() is not None


def _parse_expiry(value: str | None) -> str:
    """把 ISO 到期时间转成可读的本地时间字符串。"""
    if not value:
        return "永久"
    try:
        return datetime.fromisoformat(value).astimezone().strftime("%Y-%m-%d %H:%M:%S")
    except ValueError:
        return value


def format_ban_row(row: dict[str, Any]) -> dict[str, Any]:
    """给接口输出补上人类可读字段。"""
    return {
        **row,
        "dry_run": bool(row.get("dry_run")),
        "expires_at_text": _parse_expiry(row.get("expires_at")),
        "created_at_text": str(row.get("created_at") or "").replace("T", " ")[:19],
    }


def _process_user() -> str:
    """当前进程的运行身份（用于界面提示「为什么没有权限」）。"""
    try:
        return getpass.getuser()
    except (KeyError, OSError):  # pragma: no cover - 极少数容器环境没有 passwd 条目
        return str(os.getpid())


def _is_root() -> bool:
    """当前进程是否拥有 root / 管理员权限。"""
    if os.name == "nt":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        except (AttributeError, OSError):  # pragma: no cover - 受限环境
            return False
    return getattr(os, "geteuid", lambda: 1)() == 0


def ip_passes(ip: str) -> bool:
    """判断一个 IP 是否是“可封禁”的公网地址（供 UI 预校验）。"""
    try:
        parsed = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not is_internal_ip(str(parsed))
