"""Agent 控制通道与本机防火墙执行（客户端侧）。

C/S 拆分后，**防火墙封禁的执行只在 Agent 端**：服务端只负责把指令排队与记录，
本模块在后台线程里定期向服务端心跳、拉取待执行指令，并在**被监控主机本机**
执行 nftables / iptables / firewalld / ufw / Windows 防火墙 的封禁与解封，
再把结果回报给服务端。

只用 Python 标准库，由 ``siem_agent.py`` 在启动时拉起。
无权限（非 root / 非管理员）时会在回执里明确说明，不会假装成功。
"""
from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import threading
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any

COMMAND_TIMEOUT = 10


class FirewallError(RuntimeError):
    """防火墙命令执行失败（消息可直接回传给服务端展示）。"""


def _run(argv: list[str]) -> str:
    """执行一条本机命令并返回 stdout；失败抛 FirewallError。"""
    try:
        completed = subprocess.run(  # noqa: S603 - 参数为固定数组，不经 shell
            argv,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=COMMAND_TIMEOUT,
            check=False,
        )
    except FileNotFoundError as exc:
        raise FirewallError(f"未找到命令 {argv[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise FirewallError(f"命令超时：{' '.join(argv[:2])}") from exc
    except OSError as exc:
        raise FirewallError(f"命令无法执行：{exc}") from exc
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip()
        raise FirewallError(f"{' '.join(argv[:3])} 执行失败：{detail or '退出码 ' + str(completed.returncode)}")
    return completed.stdout or ""


def _try_run(argv: list[str]) -> bool:
    try:
        _run(argv)
        return True
    except FirewallError:
        return False


def _is_root() -> bool:
    """当前进程是否具备管理防火墙的权限（root / 管理员）。"""
    if os.name == "nt":
        try:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        except (AttributeError, OSError):
            return False
    return getattr(os, "geteuid", lambda: 1)() == 0


class NftExecutor:
    """nftables：独立 table + 集合，封禁/解封只改集合元素。"""

    name = "nftables"

    def probe(self) -> bool:
        return shutil.which("nft") is not None

    def _table(self) -> str:
        return "minisiem"

    @staticmethod
    def _set_for(ip: str) -> str:
        return "banned6" if ":" in ip else "banned"

    def _add(self, args: list[str]) -> None:
        try:
            _run(["nft", *args])
        except FirewallError as exc:
            if "exist" in str(exc).lower():
                return
            raise

    def _list_chain(self, chain: str) -> str:
        try:
            return _run(["nft", "list", "chain", "inet", self._table(), chain])
        except FirewallError:
            return ""

    def ensure(self) -> None:
        table = self._table()
        self._add(["add", "table", "inet", table])
        self._add(["add", "set", "inet", table, "banned", "{", "type", "ipv4_addr;", "}"])
        self._add(["add", "set", "inet", table, "banned6", "{", "type", "ipv6_addr;", "}"])
        for chain, hook, prio in (("input", "input", "0"), ("forward", "forward", "mangle")):
            self._add(
                ["add", "chain", "inet", table, chain, "{", "type", "filter", "hook", hook,
                 "priority", prio, ";", "policy", "accept", ";", "}"]
            )
            rules = self._list_chain(chain)
            if "@banned" not in rules:
                self._add(["add", "rule", "inet", table, chain, "ip", "saddr", "@banned", "drop"])
            if "@banned6" not in rules:
                self._add(["add", "rule", "inet", table, chain, "ip6", "saddr", "@banned6", "drop"])

    def ban(self, ip: str) -> None:
        self.ensure()
        try:
            _run(["nft", "add", "element", "inet", self._table(), self._set_for(ip), "{", ip, "}"])
        except FirewallError as exc:
            if "exist" not in str(exc).lower():
                raise

    def unban(self, ip: str) -> None:
        try:
            _run(["nft", "delete", "element", "inet", self._table(), self._set_for(ip), "{", ip, "}"])
        except FirewallError as exc:
            text = str(exc).lower()
            if "no such" not in text and "does not exist" not in text and "not found" not in text:
                raise


class IptablesExecutor:
    """iptables：独立 MINISIEM_BAN 链，挂在 INPUT（以及 DOCKER-USER 存在时）。"""

    name = "iptables"
    CHAIN = "MINISIEM_BAN"

    def probe(self) -> bool:
        return shutil.which("iptables") is not None

    def ensure(self) -> None:
        if not _try_run(["iptables", "-S", self.CHAIN]):
            _run(["iptables", "-N", self.CHAIN])
        if not _try_run(["iptables", "-C", "INPUT", "-j", self.CHAIN]):
            _run(["iptables", "-I", "INPUT", "1", "-j", self.CHAIN])
        if _try_run(["iptables", "-S", "DOCKER-USER"]):
            if not _try_run(["iptables", "-C", "DOCKER-USER", "-j", self.CHAIN]):
                _run(["iptables", "-I", "DOCKER-USER", "1", "-j", self.CHAIN])

    def ban(self, ip: str) -> None:
        self.ensure()
        if _try_run(["iptables", "-C", self.CHAIN, "-s", ip, "-j", "DROP"]):
            return
        _run(["iptables", "-A", self.CHAIN, "-s", ip, "-j", "DROP"])

    def unban(self, ip: str) -> None:
        for _ in range(8):
            if not _try_run(["iptables", "-C", self.CHAIN, "-s", ip, "-j", "DROP"]):
                return
            _run(["iptables", "-D", self.CHAIN, "-s", ip, "-j", "DROP"])


class FirewalldExecutor:
    """firewalld：rich rule，持久化写 permanent 配置。"""

    name = "firewalld"

    def probe(self) -> bool:
        if not shutil.which("firewall-cmd"):
            return False
        try:
            return "running" in _run(["firewall-cmd", "--state"]).lower()
        except FirewallError:
            return False

    @staticmethod
    def _rule(ip: str) -> str:
        return f'rule family="ipv4" source address="{ip}" reject'

    def ban(self, ip: str) -> None:
        rule = self._rule(ip)
        _run(["firewall-cmd", "--add-rich-rule=" + rule])
        _try_run(["firewall-cmd", "--permanent", "--add-rich-rule=" + rule])

    def unban(self, ip: str) -> None:
        rule = self._rule(ip)
        _try_run(["firewall-cmd", "--remove-rich-rule=" + rule])
        _try_run(["firewall-cmd", "--permanent", "--remove-rich-rule=" + rule])


class UfwExecutor:
    """ufw：按来源 IP 拒绝所有入站。"""

    name = "ufw"

    def probe(self) -> bool:
        return shutil.which("ufw") is not None

    def ban(self, ip: str) -> None:
        _run(["ufw", "deny", "from", ip, "to", "any"])

    def unban(self, ip: str) -> None:
        _try_run(["ufw", "delete", "deny", "from", ip, "to", "any"])


class WindowsExecutor:
    """Windows 防火墙：netsh 按 IP 新增/删除入站阻止规则。"""

    name = "windows"

    @staticmethod
    def _rule(ip: str) -> str:
        return f"MiniSIEM-Ban-{ip}"

    def probe(self) -> bool:
        return os.name == "nt" and shutil.which("netsh") is not None

    def ban(self, ip: str) -> None:
        _run(["netsh", "advfirewall", "firewall", "add", "rule", "name=" + self._rule(ip),
              "dir=in", "action=block", "remoteip=" + ip])

    def unban(self, ip: str) -> None:
        _try_run(["netsh", "advfirewall", "firewall", "delete", "rule", "name=" + self._rule(ip)])


EXECUTORS = (NftExecutor, IptablesExecutor, FirewalldExecutor, UfwExecutor, WindowsExecutor)


def available_firewalls() -> tuple[list[str], Any]:
    """返回本机可用的防火墙名称列表与选中的执行器（无可用时 ([], None)）。"""
    names: list[str] = []
    chosen: Any = None
    for cls in EXECUTORS:
        try:
            executor = cls()
            if executor.probe():
                names.append(cls.name)
                if chosen is None:
                    chosen = executor
        except Exception:  # noqa: BLE001 - 单个实现探测失败不影响其它
            continue
    return names, chosen


def select_executor(preferred: str | None = None) -> tuple[Any, str]:
    """按指定实现选择本机执行器；preferred 为空/auto 时取第一个可用实现。

    返回 (执行器或 None, 错误信息)。
    """
    firewalls, chosen = available_firewalls()
    wanted = str(preferred or "").strip().lower()
    if wanted and wanted != "auto":
        for cls in EXECUTORS:
            if cls.name != wanted:
                continue
            try:
                executor = cls()
                if executor.probe():
                    return executor, ""
                return None, f"本机未安装或无法使用指定的防火墙实现：{wanted}"
            except Exception as exc:  # noqa: BLE001
                return None, f"探测指定的防火墙实现 {wanted} 失败：{exc}"
        return None, f"不支持的防火墙实现：{wanted}"
    if chosen is None:
        return None, "本机没有可用的防火墙（nftables/iptables/firewalld/ufw/Windows 防火墙）"
    return chosen, ""


def execute_command(command: dict[str, Any], chosen: Any) -> tuple[bool, dict[str, Any]]:
    """执行一条指令，返回 (是否成功, 结果字典)。

    若指令 params 里带 provider（且非 auto），按指定实现执行；chosen 仅为默认执行器。
    """
    action = str(command.get("action") or "")
    params = command.get("params") or {}
    ip = str(params.get("ip") or "").strip()
    if action not in ("firewall_ban", "firewall_unban"):
        return False, {"ok": False, "error": f"不支持的动作：{action}"}
    if not ip:
        return False, {"ok": False, "error": "缺少 ip 参数"}
    preferred = str(params.get("provider") or "").strip()
    if preferred and preferred != "auto":
        chosen, error = select_executor(preferred)
        if chosen is None:
            return False, {"ok": False, "ip": ip, "error": error}
    if chosen is None:
        return False, {"ok": False, "error": "本机没有可用的防火墙（nftables/iptables/firewalld/ufw/Windows 防火墙）"}
    if not _is_root():
        return False, {"ok": False, "provider": chosen.name, "ip": ip,
                       "error": "Agent 进程没有管理员/root 权限，无法执行防火墙操作"}
    try:
        if action == "firewall_ban":
            chosen.ban(ip)
            return True, {"ok": True, "provider": chosen.name, "ip": ip,
                          "message": f"已在 {chosen.name} 封禁 {ip}"}
        chosen.unban(ip)
        return True, {"ok": True, "provider": chosen.name, "ip": ip,
                      "message": f"已在 {chosen.name} 解封 {ip}"}
    except FirewallError as exc:
        return False, {"ok": False, "provider": chosen.name, "ip": ip, "error": str(exc)[:300]}


class ControlClient:
    """向服务端 Agent 控制接口发起 HTTP 请求（只用标准库）。"""

    def __init__(self, base_url: str, token: str, timeout: float = 15.0) -> None:
        self.base = base_url.rstrip("/") + "/api/v1/agent"
        self.token = token
        self.timeout = timeout

    def _post(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        request = urllib.request.Request(
            self.base + path,
            data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-Agent-Token": self.token},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def heartbeat(self, info: dict[str, Any]) -> dict[str, Any]:
        """发送心跳，返回服务端响应（commands / config / config_version）。"""
        body = self._post("/heartbeat", info)
        return body if isinstance(body, dict) else {}

    def report(self, cmd_id: str, agent_id: str, ok: bool, result: dict[str, Any]) -> None:
        self._post(f"/commands/{cmd_id}/result", {
            "agent_id": agent_id,
            "status": "done" if ok else "failed",
            "result": result,
        })


def _load_agent_id(state_dir: Path) -> str:
    """读取/生成稳定的 Agent 标识（持久化在状态目录）。"""
    path = state_dir / "agent_id"
    try:
        if path.exists():
            value = path.read_text(encoding="utf-8").strip()
            if value:
                return value
    except OSError:
        pass
    value = f"{platform.node()}-{uuid.uuid4().hex[:12]}"
    try:
        path.write_text(value, encoding="utf-8")
    except OSError:
        pass
    return value


class ControlLoop:
    """后台线程：定期心跳 + 拉取指令 + 在本机执行 + 回报结果。"""

    def __init__(
        self,
        url: str,
        token: str,
        hostname: str,
        state_dir: Path,
        *,
        version: str = "",
        interval: float = 5.0,
        on_config: Any = None,
    ) -> None:
        try:
            from agent_extras import AGENT_VERSION, collect_assets
        except ImportError:  # 包模式
            from .agent_extras import AGENT_VERSION, collect_assets  # type: ignore

        self.client = ControlClient(url, token)
        self.state_dir = Path(state_dir)
        self.agent_id = _load_agent_id(self.state_dir)
        firewalls, _chosen = available_firewalls()
        self._collect_assets = collect_assets
        self._on_config = on_config
        # 每 30 秒刷新一次资产/端口采集
        self._assets_at = 0.0
        self._assets_cache: dict[str, Any] = {}
        self.info = {
            "agent_id": self.agent_id,
            "hostname": hostname,
            "version": version or AGENT_VERSION,
            "platform": platform.platform(),
            "capabilities": [
                "fetch_logs", "firewall_ban", "firewall_unban",
                "local_cache", "asset_report", "remote_config", "self_upgrade",
            ],
            "firewalls": sorted(firewalls),
            "privileged": _is_root(),
            "assets": {},
            "config_version": 0,
        }
        self.interval = max(1.0, interval)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._run, name="agent-control", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def tick(self) -> int:
        """执行一轮心跳/指令处理，返回本轮执行的指令数。"""
        now = time.monotonic()
        if now - self._assets_at > 30 or not self._assets_cache:
            try:
                self._assets_cache = self._collect_assets()
                self._assets_at = now
            except Exception as exc:  # noqa: BLE001 - 资产采集失败不影响心跳
                print(f"[WARN] 资产/端口采集失败：{exc}")
        self.info["assets"] = self._assets_cache
        body = self.client.heartbeat(self.info)
        # 远程配置：服务端下发时回调主循环热更新
        remote = body.get("config") or {}
        version = int(body.get("config_version") or 0)
        if remote and version > int(self.info.get("config_version") or 0):
            if callable(self._on_config):
                try:
                    self._on_config(remote, version)
                    self.info["config_version"] = version
                except Exception as exc:  # noqa: BLE001
                    print(f"[WARN] 应用远程配置失败：{exc}")
        commands = list(body.get("commands") or [])
        handled = 0
        for command in commands:
            cmd_id = str(command.get("id") or "")
            if not cmd_id:
                continue
            action = str(command.get("action") or "")
            if action == "upgrade":
                ok, result = self._do_upgrade(command)
            else:
                firewalls, chosen = available_firewalls()
                ok, result = execute_command(command, chosen)
            handled += 1
            try:
                self.client.report(cmd_id, self.agent_id, ok, result)
            except Exception as exc:  # noqa: BLE001 - 回报失败不影响下一轮心跳
                print(f"[WARN] 回报指令 {cmd_id} 失败：{exc}")
        return handled

    def _do_upgrade(self, command: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
        """执行自升级指令：下载校验后替换自身文件。"""
        try:
            from agent_extras import perform_upgrade
        except ImportError:  # 包模式
            from .agent_extras import perform_upgrade  # type: ignore

        params = command.get("params") or {}
        ok, message = perform_upgrade(
            str(params.get("url") or ""),
            str(params.get("sha256") or ""),
            str(params.get("version") or ""),
        )
        return ok, {"ok": ok, "message": message, "restart_required": ok}

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self.tick()
            except Exception as exc:  # noqa: BLE001 - 服务端不可达等不退出线程
                print(f"[WARN] 控制通道心跳失败：{exc}")
            self._stop.wait(self.interval)
