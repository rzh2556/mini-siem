"""Agent 扩展能力（客户端侧）。

包含：
- 断网本地缓存（Outbox）：上报失败的批次落盘，恢复后补传；
- 本机资产/端口采集：主机名、IP、MAC、系统/内核、运行时长、监听端口；
- 远程配置应用：服务端下发的采集源启停、采集间隔等；
- 自升级：下载新版本、校验 sha256 后替换自身文件。

仅用标准库，由 ``siem_agent.py`` 调用。
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
import uuid
from pathlib import Path
from typing import Any

AGENT_VERSION = "2.0.0"
MAX_OUTBOX_ITEMS = 5000


# ---------------------------------------------------------------- 本地缓存（Outbox）


class Outbox:
    """上报失败的批次落盘到状态目录，下次启动/下一轮先补传。

    文件格式：每行一个 JSON：``{"source_type": str, "events": [...]}``。
    """

    def __init__(self, state_dir: Path) -> None:
        self.path = Path(state_dir) / "outbox.jsonl"

    def append(self, source_type: str, events: list[dict]) -> int:
        """追加一批事件到本地缓存，返回当前缓存条数。"""
        if not events:
            return self.count()
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps({"source_type": source_type, "events": events}, ensure_ascii=False))
                handle.write("\n")
        except OSError as exc:
            print(f"[WARN] 写入本地缓存失败：{exc}", file=sys.stderr)
        return self.count()

    def _read_lines(self) -> list[dict]:
        if not self.path.exists():
            return []
        items: list[dict] = []
        try:
            with self.path.open("r", encoding="utf-8") as handle:
                for line in handle:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        items.append(json.loads(line))
                    except ValueError:
                        continue
        except OSError:
            return []
        return items

    def count(self) -> int:
        return len(self._read_lines())

    def flush(self, reporter: Any, batch_size: int = 500) -> int:
        """尝试补传缓存中的批次，返回成功补传的事件条数。失败则保留剩余缓存。"""
        lines = self._read_lines()
        if not lines:
            return 0
        sent = 0
        remaining: list[dict] = []
        for index, item in enumerate(lines):
            source_type = str(item.get("source_type") or "syslog")
            events = item.get("events") or []
            try:
                for start in range(0, len(events), max(1, batch_size)):
                    reporter.send(source_type, events[start : start + max(1, batch_size)])
                sent += len(events)
            except Exception as exc:  # noqa: BLE001 - 补传失败保留剩余缓存
                print(f"[WARN] 补传本地缓存失败（保留 {len(lines) - index} 批）：{exc}", file=sys.stderr)
                remaining = lines[index:]
                break
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            if remaining:
                tmp = self.path.with_suffix(".tmp")
                with tmp.open("w", encoding="utf-8") as handle:
                    for item in remaining:
                        handle.write(json.dumps(item, ensure_ascii=False))
                        handle.write("\n")
                os.replace(tmp, self.path)
            else:
                self.path.unlink(missing_ok=True)
        except OSError as exc:
            print(f"[WARN] 更新本地缓存失败：{exc}", file=sys.stderr)
        return sent


# ---------------------------------------------------------------- 资产/端口采集


def _listening_ports() -> list[int]:
    """获取本机监听端口（尽量用标准库/系统命令；失败返回空列表）。"""
    ports: set[int] = set()
    if os.name == "nt":
        try:
            output = subprocess.run(
                ["netstat", "-ano", "-p", "tcp"], capture_output=True, text=True, timeout=5,
                encoding="utf-8", errors="replace", check=False,
            ).stdout
            for line in output.splitlines():
                parts = line.split()
                if len(parts) >= 4 and parts[0].upper() == "TCP" and parts[3].upper() == "LISTENING":
                    addr = parts[1]
                    if ":" in addr:
                        try:
                            ports.add(int(addr.rsplit(":", 1)[1]))
                        except ValueError:
                            pass
        except (OSError, subprocess.SubprocessError):
            pass
        return sorted(ports)
    # Linux: 读 /proc/net/tcp 与 tcp6（状态 0A = LISTEN）
    for name in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(name, "r", encoding="utf-8", errors="ignore") as handle:
                next(handle, None)
                for line in handle:
                    parts = line.split()
                    if len(parts) > 3 and parts[3].upper() == "0A":
                        try:
                            ports.add(int(parts[1].rsplit(":", 1)[1], 16))
                        except (ValueError, IndexError):
                            pass
        except OSError:
            continue
    if not ports:
        try:
            output = subprocess.run(["ss", "-ltn"], capture_output=True, text=True, timeout=5).stdout
            for line in output.splitlines()[1:]:
                parts = line.split()
                if len(parts) >= 4 and ":" in parts[3]:
                    try:
                        ports.add(int(parts[3].rsplit(":", 1)[1]))
                    except ValueError:
                        pass
        except (OSError, subprocess.SubprocessError):
            pass
    return sorted(ports)


def collect_assets() -> dict[str, Any]:
    """采集本机静态资产信息（主机名/IP/MAC/系统/内核/运行时长/监听端口）。"""
    hostname = socket.gethostname()
    ips: list[str] = []
    try:
        for info in socket.getaddrinfo(hostname, None):
            addr = info[4][0]
            if addr not in ips and not addr.startswith("127.") and ":" not in addr:
                ips.append(addr)
    except OSError:
        pass
    if not ips:
        try:
            ips = [socket.gethostbyname(hostname)]
        except OSError:
            ips = []
    mac = ""
    try:
        node = uuid.getnode()
        mac = ":".join(f"{(node >> shift) & 0xFF:02x}" for shift in range(40, -8, -8))
    except Exception:  # noqa: BLE001
        pass
    return {
        "hostname": hostname,
        "ips": ips,
        "mac": mac,
        "os": platform.platform(),
        "kernel": platform.release(),
        "machine": platform.machine(),
        "uptime_seconds": int(time.monotonic()),
        "ports": _listening_ports(),
        "collected_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


# ---------------------------------------------------------------- 远程配置


def apply_remote_config(base: dict[str, Any], remote: dict[str, Any]) -> dict[str, Any]:
    """把服务端下发的远程配置合并进本地配置（返回新配置，不修改入参）。

    支持：sources（启用的采集源名称列表）、interval、max_bytes_per_round、max_events_per_round。
    其它字段忽略。remote 为空时原样返回 base。
    """
    if not remote or not isinstance(remote, dict):
        return base
    merged = json.loads(json.dumps(base, ensure_ascii=False))
    server = merged.setdefault("server", {})
    if isinstance(remote.get("interval"), (int, float)) and remote["interval"] >= 1:
        server["interval"] = int(remote["interval"])
    for key in ("max_bytes_per_round", "max_events_per_round"):
        if isinstance(remote.get(key), (int, float)) and remote[key] > 0:
            server[key] = int(remote[key])
    enabled_names = remote.get("sources")
    if isinstance(enabled_names, list) and enabled_names:
        allowed = {str(name) for name in enabled_names}
        for source in merged.get("sources", []):
            source["enabled"] = str(source.get("name") or "") in allowed
    return merged


# ---------------------------------------------------------------- 自升级


def perform_upgrade(url: str, sha256: str, version: str, target_file: Path | None = None) -> tuple[bool, str]:
    """下载新版本 Agent 文件，校验 sha256 后替换自身。

    返回 (是否成功, 消息)。替换后当前进程仍在跑旧代码，重启 Agent 生效。
    """
    target = Path(target_file or Path(__file__).resolve().parent / "siem_agent.py")
    if not url:
        return False, "升级地址为空"
    tmp = target.with_suffix(".upgrade.tmp")
    try:
        request = urllib.request.Request(url, headers={"User-Agent": f"MiniSIEM-Agent/{AGENT_VERSION}"})
        with urllib.request.urlopen(request, timeout=60) as resp:
            data = resp.read(20 * 1024 * 1024)
        if sha256:
            digest = hashlib.sha256(data).hexdigest()
            if digest.lower() != sha256.strip().lower():
                return False, f"校验失败：下载文件 sha256={digest} 与声明的 {sha256} 不一致"
        # 简单校验是 Python 源码
        if b"def main(" not in data:
            return False, "下载内容不是有效的 Agent 文件"
        tmp.write_bytes(data)
        backup = target.with_suffix(".bak")
        if target.exists():
            shutil.copy2(target, backup)
        os.replace(tmp, target)
        (target.parent / "version").write_text(version, encoding="utf-8")
        return True, f"已下载并替换为 {version}，重启 Agent 后生效"
    except Exception as exc:  # noqa: BLE001 - 升级失败不应影响当前运行
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        return False, f"升级失败：{exc}"
