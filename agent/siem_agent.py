#!/usr/bin/env python3
"""Mini SIEM 采集 Agent：采集 Linux 日志文件与 Windows 事件日志并上报到服务端。

特点：
1. 仅依赖 Python 3.8+ 标准库（Windows 事件日志采集需要 pywin32）；
2. 通过状态文件记录读取偏移量，**上报成功后才推进游标**，服务端不可达时
   下轮从同一位置重试，不丢日志（最多重复上报一个批次）；状态文件原子写入
   （tmp + fsync + os.replace），损坏时自动备份为 .broken 并从零重采；
3. 支持日志轮转（文件被截断或 inode 变化时自动从头读取）；
4. 单批体积超限（服务端 413）时自动拆半重发；可重试错误按指数退避，每个
   日志源独立退避（指数增长，上限 300 秒），单个坏源不会拖慢其它源；
5. 单轮读取有字节上限（默认 8 MB），停机数日后不会把整个日志读进内存；
   文件末尾没有换行的残行会留到下一轮，避免半行被截断后永久丢失；
6. 通过状态目录下的锁文件保证单实例运行，防止双实例重复上报、互相覆盖游标。

用法：
    python siem_agent.py --config config.yml
    python siem_agent.py --config config.yml --once      # 只采集一次，便于验证
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import sys
import time
import traceback
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

try:  # YAML 为可选依赖，缺失时使用 JSON 配置
    import yaml
except ImportError:  # pragma: no cover
    yaml = None

DEFAULT_STATE_DIR = Path(__file__).resolve().parent / "state"

try:
    from agent_control import ControlLoop, _load_agent_id
    from agent_extras import AGENT_VERSION, Outbox, apply_remote_config
except ImportError:  # 作为包/不同工作目录运行时
    from .agent_control import ControlLoop, _load_agent_id  # type: ignore
    from .agent_extras import AGENT_VERSION, Outbox, apply_remote_config  # type: ignore

# 加密上报模块是新增文件：只替换 siem_agent.py 的旧主机上可能不存在，缺失时自动禁用加密上报。
try:
    from ingest_crypto import IngestCryptoError, IngestEnveloper, resolve_public_key
except ImportError:
    try:
        from .ingest_crypto import IngestCryptoError, IngestEnveloper, resolve_public_key  # type: ignore
    except ImportError:
        class IngestCryptoError(RuntimeError):  # type: ignore[no-redef]
            """加密上报模块不可用时的占位异常。"""

        IngestEnveloper = None  # type: ignore[assignment,misc]

        def resolve_public_key(server: dict, config_dir: Path | None = None):  # type: ignore[misc]
            return None

# 单轮从单个日志文件最多读取的字节数：停机数日后 offset 与 EOF 之间可能
# 差出几个 GB，一次读完会让 lines/offsets/payload 三份数据同时驻留内存。
DEFAULT_MAX_BYTES_PER_ROUND = 8 * 1024 * 1024
# 单轮从单个 Windows 频道最多拉取的事件数（首跑不会回补整个 Security 日志）
DEFAULT_MAX_EVENTS_PER_ROUND = 2000
# 上报 HTTP 超时（秒），可由 server.timeout_seconds 覆盖并钳制在 5~120
DEFAULT_TIMEOUT_SECONDS = 30
# 文件读取的分块大小：按块读取才能精确统计「本轮已读字节数」
READ_CHUNK_BYTES = 256 * 1024


# ---------------------------------------------------------------- 配置


def load_config(path: str) -> dict:
    text = Path(path).read_text(encoding="utf-8")
    if yaml is not None:
        return yaml.safe_load(text)
    return json.loads(text)


def _as_int(value: object, default: int, minimum: int | None = None, maximum: int | None = None) -> int:
    try:
        number = int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return default
    if minimum is not None:
        number = max(minimum, number)
    if maximum is not None:
        number = min(maximum, number)
    return number


def validate_config(config: dict) -> list[str]:
    errors: list[str] = []
    server = config.get("server")
    if not isinstance(server, dict):
        return ["缺少 server 配置段（需包含 url / token）"]
    url = str(server.get("url") or "").strip()
    token = str(server.get("token") or "").strip()
    if not url:
        errors.append("server.url 未配置")
    else:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            errors.append(f"server.url 不是合法的 http(s) 地址：{url}")
    if not token:
        errors.append("server.token 为空（需与服务端 .env 的 AGENT_TOKEN 一致）")
    sources = config.get("sources")
    if not isinstance(sources, list) or not sources:
        errors.append("sources 未配置任何日志源")
    return errors


def warn_insecure_transport(url: str) -> None:
    parts = urlsplit(url)
    if parts.scheme != "http":
        return
    host = (parts.hostname or "").lower()
    if host in ("", "localhost", "127.0.0.1", "::1"):
        return
    banner = "!" * 78
    print(banner, file=sys.stderr)
    print(f"[WARN] 上报地址 {url} 使用明文 HTTP：AGENT_TOKEN 会以明文在网络中传输。", file=sys.stderr)
    print("[WARN] 含令牌的请求一旦被嗅探，攻击者即可向服务端伪造日志。建议改 https://，", file=sys.stderr)
    print("[WARN] 或只在受信内网 / SSH 隧道 / WireGuard 中传输。", file=sys.stderr)
    print(banner, file=sys.stderr)


class AgentState:

    def __init__(self, state_dir: Path) -> None:
        self.path = state_dir / "agent_state.json"
        self.data: dict = {}
        if not self.path.exists():
            return
        try:
            loaded = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            # 进程被 kill 在写盘中途会留下截断的 JSON；此时不能让 Agent 直接起不来
            broken = self.path.with_name(self.path.name + ".broken")
            try:
                self.path.replace(broken)
            except OSError:
                pass
            print(
                f"[WARN] 状态文件损坏（{exc}），已备份为 {broken} 并从零开始采集；"
                "可能重复上报最近一批日志",
                file=sys.stderr,
            )
            return
        if isinstance(loaded, dict):
            self.data = loaded

    def get(self, key: str) -> dict:
        return self.data.get(key, {})

    def set(self, key: str, value: dict) -> None:
        """更新某个日志源的状态并原子落盘（临时文件 fsync 后 os.replace，防掉电产生 0 字节状态）。"""
        self.data[key] = value
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + ".tmp")
        payload = json.dumps(self.data, ensure_ascii=False, indent=2)
        with tmp.open("w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.path)
        try:
            dir_fd = os.open(str(self.path.parent), os.O_RDONLY)
        except OSError:
            return  # Windows 不允许以 O_RDONLY 打开目录，跳过
        try:
            os.fsync(dir_fd)
        except OSError:
            pass
        finally:
            os.close(dir_fd)


class SingleInstanceLock:

    def __init__(self, state_dir: Path) -> None:
        self.path = state_dir / "agent.lock"
        self._fh = None

    def acquire(self) -> bool:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            fh = open(self.path, "r+b")
        except FileNotFoundError:
            fh = open(self.path, "w+b")
        try:
            fh.seek(0, os.SEEK_END)
            if fh.tell() == 0:
                # msvcrt.locking 锁的是字节区间，文件至少要有 1 字节
                fh.write(b"\0")
                fh.flush()
            fh.seek(0)
            if os.name == "nt":  # pragma: no cover - 平台分支
                import msvcrt

                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            fh.close()
            return False
        self._fh = fh
        return True

    def release(self) -> None:
        fh, self._fh = self._fh, None
        if fh is None:
            return
        try:
            if os.name == "nt":  # pragma: no cover - 平台分支
                import msvcrt

                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        finally:
            fh.close()


# ---------------------------------------------------------------- 上报


class SendError(Exception):

    def __init__(
        self,
        message: str,
        retryable: bool = True,
        split: bool = False,
        retry_after: float | None = None,
    ) -> None:
        super().__init__(message)
        self.retryable = retryable
        self.split = split
        self.retry_after = retry_after


def _parse_retry_after(value: str | None) -> float | None:
    if not value:
        return None
    try:
        seconds = float(value.strip())
    except ValueError:
        return None
    return max(0.0, min(seconds, 300.0))


class Reporter:

    def __init__(
        self,
        url: str,
        token: str,
        host: str,
        batch_size: int = 500,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        *,
        enveloper: IngestEnveloper | None = None,
        force_encrypted: bool = False,
    ) -> None:
        base = url.rstrip("/")
        self.encrypted = enveloper is not None or force_encrypted
        self.enveloper = enveloper
        self.endpoint = base + ("/api/v1/ingest/encrypted" if self.encrypted else "/api/v1/ingest")
        self.token = token
        self.host = host
        self.batch_size = batch_size
        # 超时可配置：内网高延迟可调大，公网不稳定时可调小；钳制在 5~120 秒，
        # 避免配置成 0 导致立即超时、或配成 1 小时导致线程长期挂死。
        self.timeout = _as_int(timeout, DEFAULT_TIMEOUT_SECONDS, 5, 120)

    def close(self) -> None:
        """预留的收尾钩子（urllib 无连接池，无需额外释放）。"""

    def _build_body(self, source_type: str, events: list[dict]) -> bytes:
        payload = {"host": self.host, "source_type": source_type, "events": events}
        if self.enveloper is not None:
            envelope = self.enveloper.seal(payload)
            return json.dumps(envelope, ensure_ascii=False).encode("utf-8")
        return json.dumps(payload, ensure_ascii=False).encode("utf-8")

    def send(self, source_type: str, events: list[dict]) -> int:
        if not events:
            return 0
        try:
            payload = self._build_body(source_type, events)
        except IngestCryptoError as exc:
            raise SendError(f"加密上报失败：{exc}", retryable=False) from exc
        request = urllib.request.Request(
            self.endpoint,
            data=payload,
            headers={"Content-Type": "application/json", "X-Agent-Token": self.token},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as resp:
                body = json.loads(resp.read().decode("utf-8"))
                return int(body.get("accepted", 0))
        except urllib.error.HTTPError as exc:
            detail = exc.read(200).decode("utf-8", "ignore")
            if exc.code == 413:
                # 单批体积/条数超限：拆成两半重发，而不是整批永远失败
                raise SendError(f"单批体积超限（413）：{detail}", retryable=False, split=True) from exc
            if exc.code == 426:
                # 服务端要求加密上报但当前 Reporter 仍是明文模式：不重试，提示升级配置
                raise SendError(
                    f"服务端要求加密上报（426）：{detail}；请更新 Agent 并在 config.yml 配置服务端公钥",
                    retryable=False,
                ) from exc
            if exc.code == 429:
                # 429 是可重试的：服务端只是暂时限流。若带 Retry-After 就照它等待，
                # 否则固定 5 秒重试会在限流窗口内空转。
                retry_after = _parse_retry_after(exc.headers.get("Retry-After") if exc.headers else None)
                raise SendError(
                    f"服务端限流（429）：{detail}",
                    retryable=True,
                    retry_after=retry_after,
                ) from exc
            if exc.code == 403:
                # 服务端在「系统设置」里关掉了自动采集：不是令牌问题，也不该高频重试
                raise SendError(
                    f"服务端已关闭自动采集（403）：{detail}；游标已保留，重新开启后会自动续传",
                    retryable=False,
                ) from exc
            retryable = exc.code >= 500
            raise SendError(f"上报失败 HTTP {exc.code}: {detail}", retryable=retryable) from exc
        except urllib.error.URLError as exc:
            raise SendError(f"无法连接服务端 {self.endpoint}: {exc.reason}") from exc
        except ValueError as exc:
            raise SendError(f"服务端返回非 JSON 响应，无法确认接收条数: {exc}") from exc


# ---------------------------------------------------------------- 文件采集


def read_new_lines(
    state: AgentState, source: dict, max_bytes_per_round: int = DEFAULT_MAX_BYTES_PER_ROUND
) -> tuple[list[str], list[int], dict]:
    """增量读取文本新增行，返回 (新增行, 行偏移, 新游标)，不落盘（上报成功后由调用方推进游标）；末尾残行不推进 offset。"""
    path = Path(source["path"])
    key = source["name"]
    stat = path.stat()
    prev = state.get(key)
    offset = _as_int(prev.get("offset", 0), 0, 0)
    inode = prev.get("inode")

    # 文件被轮转或截断时从头读取
    current_inode = getattr(stat, "st_ino", None)
    if inode is not None and current_inode is not None and inode != current_inode:
        offset = 0
    if stat.st_size < offset:
        offset = 0

    limit = max(1024, _as_int(max_bytes_per_round, DEFAULT_MAX_BYTES_PER_ROUND, 1024))
    encoding = source.get("encoding", "utf-8")
    lines: list[str] = []
    offsets: list[int] = []
    # buf_start 是 buf[0] 对应的文件绝对偏移；用二进制读取才能精确控制字节数，
    # 文本模式下 tell() 的字节语义依赖实现，无法可靠地做预算。
    with path.open("rb") as fh:
        fh.seek(offset)
        buf = b""
        buf_start = offset
        while True:
            consumed = buf_start + len(buf) - offset
            remaining = limit - consumed
            if remaining <= 0:
                break
            chunk = fh.read(min(READ_CHUNK_BYTES, remaining))
            if not chunk:
                break  # 已到 EOF
            buf += chunk
            while True:
                newline = buf.find(b"\n")
                if newline < 0:
                    break
                raw_line = buf[:newline]
                end = buf_start + newline + 1
                buf = buf[newline + 1 :]
                buf_start = end
                # errors="ignore" 与原先文本模式一致：坏字节不能卡住整条日志
                text = raw_line.decode(encoding, "ignore").rstrip("\r")
                if text.strip():
                    lines.append(text)
                    offsets.append(end)

        cursor_offset = buf_start
        dropped = False
        if buf and not offsets and len(buf) >= limit:
            # 整轮预算都花在同一条没有换行的超长行上：整行丢弃并跳到下一个换行，
            # 让游标继续前进（磁盘上的日志行通常远小于 8 MB，这里只兜底）。
            dropped = True
            while True:
                chunk = fh.read(READ_CHUNK_BYTES)
                if not chunk:
                    cursor_offset = fh.tell()
                    break
                newline = chunk.find(b"\n")
                if newline >= 0:
                    cursor_offset = fh.tell() - len(chunk) + newline + 1
                    break
            print(
                f"[WARN] {key}: 单行长度超过 max_bytes_per_round ({limit} 字节)，"
                f"已丢弃该行并推进游标到 {cursor_offset}",
                file=sys.stderr,
            )

    cursor: dict = {
        "path": str(path),
        "inode": current_inode,
        "offset": cursor_offset,
    }
    if dropped:
        # 本轮没有可上报内容，但游标仍需落盘（否则下轮会重复丢弃同一行）
        cursor["skip"] = True
    return lines, offsets, cursor


# ---------------------------------------------------------------- Windows 事件日志

# Windows 事件 XML 命名空间
EVT_NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

# 事件数据字段 -> 归一化字段的映射
FIELD_ALIASES = {
    "user": ["TargetUserName", "SubjectUserName", "NewTargetUserName", "MemberName", "param1"],
    "src_ip": ["IpAddress", "ClientAddress", "SourceNetworkAddress"],
    "process": ["NewProcessName", "ImagePath", "ProcessName", "ServiceFileName"],
    "command": ["ProcessCommandLine", "CommandLine", "ServiceStartName"],
}


def read_windows_events(
    state: AgentState, source: dict, max_events: int = DEFAULT_MAX_EVENTS_PER_ROUND
) -> tuple[list[dict], dict]:
    try:
        import win32evtlog  # type: ignore
    except ImportError:
        print("[WARN] 未安装 pywin32，跳过 Windows 事件日志采集（pip install pywin32）", file=sys.stderr)
        return [], {}

    channel = source.get("windows_event_log", "Security")
    event_ids = source.get("event_ids") or []
    key = source["name"]
    prev = state.get(key)
    last_record = _as_int(prev.get("last_record_id", 0), 0, 0)
    pending_upper = _as_int(prev.get("pending_upper", 0), 0, 0)
    pending_max = _as_int(prev.get("pending_max", 0), 0, 0)
    first_run = last_record <= 0 and pending_upper <= 0

    conditions: list[str] = []
    if event_ids:
        conditions.append("(" + " or ".join(f"EventID={int(eid)}" for eid in event_ids) + ")")
    if pending_upper > 0:
        conditions.append(f"EventRecordID < {pending_upper}")
    xpath = "*" if not conditions else "*[System[" + " and ".join(conditions) + "]]"

    flags = win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection
    handle = win32evtlog.EvtQuery(channel, flags, xpath)
    events: list[dict] = []
    page_min = 0
    page_max = 0
    caught_up = False
    cap = max(1, min(_as_int(max_events, DEFAULT_MAX_EVENTS_PER_ROUND, 1), 50000))
    try:
        while len(events) < cap:
            batch = win32evtlog.EvtNext(handle, min(64, cap - len(events)))
            if not batch:
                break
            stop = False
            for evt in batch:
                xml_str = win32evtlog.EvtRender(evt, win32evtlog.EvtRenderEventXml)
                parsed, record_id = parse_windows_xml(xml_str, channel)
                if record_id and record_id <= last_record:
                    stop = True  # 逆序查询，遇到已处理记录即可停止
                    break
                if record_id:
                    page_min = record_id if page_min == 0 else min(page_min, record_id)
                    page_max = max(page_max, record_id)
                if first_run:
                    stop = True  # 首跑只取最新记录号，不回补历史
                    break
                if parsed:
                    events.append(parsed)
            if stop:
                caught_up = not first_run
                break
    finally:
        # 每个查询句柄都必须关闭，否则长期运行会耗尽内核句柄
        try:
            win32evtlog.EvtClose(handle)
        except Exception:  # noqa: BLE001 - 关闭失败不应影响采集主流程
            pass

    if first_run:
        if not page_max:
            return [], {}
        return [], {"last_record_id": page_max}

    if not page_max:
        # 没有任何新记录：若处于分页回溯中，说明链已走到头，游标落到链顶
        if pending_upper > 0:
            return [], {"last_record_id": max(pending_max, last_record)}
        return [], {}

    if caught_up:
        return list(reversed(events)), {"last_record_id": max(page_max, pending_max)}

    # 未追平：先把这一页上报，游标保持不动，只记录分页上界（比本页最早一条更早）
    return list(reversed(events)), {
        "last_record_id": last_record,
        "pending_upper": page_min,
        "pending_max": max(page_max, pending_max),
    }


def parse_windows_xml(xml_str: str, channel: str) -> tuple[dict | None, int]:
    root = ET.fromstring(xml_str)
    system = root.find("e:System", EVT_NS)
    if system is None:
        return None, 0

    event_id = int(system.findtext("e:EventID", "0", EVT_NS) or 0)
    record_id = int(system.findtext("e:EventRecordID", "0", EVT_NS) or 0)
    level = system.findtext("e:Level", "", EVT_NS)
    provider = system.find("e:Provider", EVT_NS)
    created = system.find("e:TimeCreated", EVT_NS)

    data: dict[str, str] = {}
    for item in root.findall(".//e:EventData/e:Data", EVT_NS):
        name = item.get("Name")
        if name:
            data[name] = (item.text or "").strip()

    fields: dict = {
        "event_id": event_id,
        "channel": channel,
        "level": int(level) if level.isdigit() else level,
        "provider": provider.get("Name") if provider is not None else None,
        "timestamp": created.get("SystemTime") if created is not None else None,
    }
    for target, aliases in FIELD_ALIASES.items():
        for alias in aliases:
            if data.get(alias):
                fields[target] = data[alias]
                break

    # 组装可读消息，便于规则按文本匹配（如 LogonType 判断 RDP）
    detail = "; ".join(f"{k}: {v}" for k, v in data.items() if v)
    fields["message"] = f"[{channel}] EventID={event_id} {detail}"[:4000]
    return fields, record_id


# ---------------------------------------------------------------- 退避 / 主循环


class SourceBackoff:

    def __init__(self, base_interval: float, max_delay: float = 300.0) -> None:
        self.base = max(1.0, float(base_interval))
        self.max_delay = max(self.base, float(max_delay))
        self._failures: dict[str, int] = {}
        self._next_at: dict[str, float] = {}

    def ready(self, name: str, now: float) -> bool:
        return now >= self._next_at.get(name, 0.0)

    def fail(self, name: str, now: float) -> float:
        failures = self._failures.get(name, 0) + 1
        self._failures[name] = failures
        delay = min(self.base * (2 ** min(failures - 1, 10)), self.max_delay)
        self._next_at[name] = now + delay
        return delay

    def success(self, name: str) -> None:
        self._failures.pop(name, None)
        self._next_at.pop(name, None)

    def failure_count(self, name: str) -> int:
        return self._failures.get(name, 0)

    def sleep_seconds(self, interval: float, now: float) -> float:
        if not self._next_at:
            return interval
        delay = min(self._next_at.values()) - now
        return max(interval, min(delay, self.max_delay))


def send_batch(
    reporter: Reporter,
    source_type: str,
    chunk: list[dict],
    depth: int = 0,
    max_attempts: int = 3,
) -> int:
    attempts = 0
    while True:
        attempts += 1
        try:
            return reporter.send(source_type, chunk)
        except SendError as exc:
            if exc.split and len(chunk) > 1 and depth < 8:
                half = len(chunk) // 2
                print(
                    f"[WARN] 单批 {len(chunk)} 条超限，拆分为 {half} + {len(chunk) - half} 条重发",
                    file=sys.stderr,
                )
                left = send_batch(reporter, source_type, chunk[:half], depth + 1, max_attempts)
                right = send_batch(reporter, source_type, chunk[half:], depth + 1, max_attempts)
                return left + right
            if not exc.retryable or attempts >= max_attempts:
                raise
            if exc.retry_after is not None:
                # 服务端明确要求等多久（429 + Retry-After）：按它的时间等
                delay = exc.retry_after
                print(
                    f"[WARN] 服务端要求 {delay:.0f} 秒后重试（Retry-After），"
                    f"第 {attempts}/{max_attempts} 次",
                    file=sys.stderr,
                )
            else:
                delay = min(2 ** (attempts - 1), 30)
                print(f"[WARN] 上报失败（{exc}），{delay} 秒后重试（第 {attempts}/{max_attempts} 次）", file=sys.stderr)
            if delay > 0:
                time.sleep(delay)


def collect_once(
    config: dict,
    state: AgentState,
    reporter: Reporter,
    backoffs: SourceBackoff | None = None,
    max_bytes_per_round: int = DEFAULT_MAX_BYTES_PER_ROUND,
    max_events_per_round: int = DEFAULT_MAX_EVENTS_PER_ROUND,
    outbox: "Outbox | None" = None,
) -> int:
    total = 0
    failed = False
    for source in config.get("sources", []):
        if not source.get("enabled", True):
            continue
        name = source.get("name", "?")
        source_type = source.get("source_type", "syslog")
        now = time.monotonic()
        if backoffs is not None and not backoffs.ready(name, now):
            continue
        payload: list[dict] = []
        offsets: list[int] = []
        cursor: dict = {}
        is_windows = bool(source.get("windows_event_log"))
        try:
            if is_windows:
                events, cursor = read_windows_events(state, source, max_events_per_round)
                payload = [
                    {"raw": e["message"], "timestamp": e.get("timestamp"), "fields": e} for e in events
                ]
            else:
                lines, offsets, cursor = read_new_lines(state, source, max_bytes_per_round)
                payload = [{"raw": line} for line in lines]
        except Exception:  # noqa: BLE001 - 单个源异常不应中断整轮采集
            print(f"[ERROR] 读取 {name} 失败：", file=sys.stderr)
            traceback.print_exc()
            failed = True
            if backoffs is not None:
                delay = backoffs.fail(name, time.monotonic())
                print(f"[WARN] {name} 读取失败，{delay:.0f} 秒内不再重试", file=sys.stderr)
            continue

        if not payload:
            # 没有可上报内容通常说明源正常（只是没有新日志），复位退避；
            # 但 Windows 首跑会返回「只含 last_record_id 的游标」：必须落盘，
            # 否则 first_run 永远为真、每轮只看最新记录号而不产生任何事件。
            if backoffs is not None:
                backoffs.success(name)
            if cursor:
                state.set(name, cursor)
            continue

        source_failed = False
        batch_size = max(1, reporter.batch_size)
        for index in range(0, len(payload), batch_size):
            chunk = payload[index : index + batch_size]
            try:
                total += send_batch(reporter, source_type, chunk)
            except SendError as exc:
                if outbox is not None and exc.retryable:
                    # 断网/服务端不可达：落盘本地缓存并推进游标，下一轮补传
                    cached = outbox.append(source_type, chunk)
                    print(
                        f"[WARN] {name} 第 {index // batch_size + 1} 批上报失败（{exc}），"
                        f"已缓存到本地队列（共 {cached} 批待补传）",
                        file=sys.stderr,
                    )
                    total += len(chunk)
                else:
                    source_failed = True
                    failed = True
                    print(
                        f"[ERROR] {name} 第 {index // batch_size + 1} 批（{len(chunk)} 条）上报失败：{exc}；"
                        "本批及之后的内容保留游标，下轮重试",
                        file=sys.stderr,
                    )
                    break
            except Exception:  # noqa: BLE001 - 序列化等意外错误同样只影响该源
                source_failed = True
                failed = True
                print(f"[ERROR] {name} 第 {index // batch_size + 1} 批上报异常：", file=sys.stderr)
                traceback.print_exc()
                break
            # 每批成功后立即推进游标，避免「整源失败导致已成功批次重复上报」
            if is_windows:
                if cursor:
                    state.set(name, cursor)
            else:
                last = index + len(chunk) - 1
                state.set(name, {**cursor, "offset": offsets[last]})

        if source_failed:
            if backoffs is not None:
                delay = backoffs.fail(name, time.monotonic())
                print(
                    f"[WARN] {name} 连续失败 {backoffs.failure_count(name)} 次，"
                    f"{delay:.0f} 秒内不再重试（其它源不受影响）",
                    file=sys.stderr,
                )
        elif backoffs is not None:
            backoffs.success(name)
    return -1 if failed and total == 0 else total


def build_reporter(config: dict, config_dir: Path | None = None) -> Reporter:
    server = config.get("server") or {}
    host = server.get("host") or socket.gethostname()
    enveloper: IngestEnveloper | None = None
    try:
        resolved = resolve_public_key(server, config_dir)
    except IngestCryptoError as exc:
        raise SendError(str(exc), retryable=False) from exc
    if resolved is not None:
        pem, _fingerprint = resolved
        agent_id = str(server.get("agent_id") or host or "agent")
        try:
            enveloper = IngestEnveloper(pem, agent_id)
        except IngestCryptoError as exc:
            raise SendError(str(exc), retryable=False) from exc
    force_encrypted = bool(server.get("ingest_encryption_required", False))
    return Reporter(
        url=str(server.get("url") or ""),
        token=str(server.get("token") or ""),
        host=host,
        batch_size=_as_int(server.get("batch_size", 500), 500, 1),
        timeout=server.get("timeout_seconds", DEFAULT_TIMEOUT_SECONDS),
        enveloper=enveloper,
        force_encrypted=force_encrypted,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Mini SIEM 日志采集 Agent")
    parser.add_argument("--config", default="config.yml", help="配置文件路径")
    parser.add_argument("--once", action="store_true", help="仅采集一轮后退出")
    parser.add_argument("--state-dir", default=str(DEFAULT_STATE_DIR), help="状态文件目录")
    args = parser.parse_args()

    try:
        config = load_config(args.config)
    except FileNotFoundError:
        print(f"[ERROR] 配置文件不存在：{args.config}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001 - YAML 语法错误等都属于配置层致命错误
        print(f"[ERROR] 读取配置失败（{args.config}）：{exc}", file=sys.stderr)
        return 2
    if not isinstance(config, dict):
        print("[ERROR] 配置文件顶层必须是键值表（server / sources）", file=sys.stderr)
        return 2

    errors = validate_config(config)
    if errors:
        for item in errors:
            print(f"[ERROR] 配置错误：{item}", file=sys.stderr)
        return 2

    server = config.get("server") or {}
    url = str(server.get("url") or "").strip()
    warn_insecure_transport(url)

    interval = max(1, _as_int(server.get("interval", 5), 5, 1))
    max_bytes = _as_int(
        server.get("max_bytes_per_round", DEFAULT_MAX_BYTES_PER_ROUND),
        DEFAULT_MAX_BYTES_PER_ROUND,
        64 * 1024,
        1024 * 1024 * 1024,
    )
    max_events = _as_int(
        server.get("max_events_per_round", DEFAULT_MAX_EVENTS_PER_ROUND),
        DEFAULT_MAX_EVENTS_PER_ROUND,
        1,
        50000,
    )

    state_dir = Path(args.state_dir)
    try:
        state_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        print(f"[ERROR] 无法创建状态目录 {state_dir}：{exc}", file=sys.stderr)
        return 2

    lock = SingleInstanceLock(state_dir)
    if not lock.acquire():
        print(
            f"[ERROR] 已存在另一个正在运行的 Agent（锁文件 {lock.path}）。\n"
            "        双实例会重复上报并互相覆盖游标，本实例退出；"
            "如确认没有其它实例，删除该锁文件后重试。",
            file=sys.stderr,
        )
        return 3

    reporter: Reporter | None = None
    control = None
    try:
        state = AgentState(state_dir)
        config_dir = Path(args.config).resolve().parent
        # 复用/预生成 Agent ID，与随后启动的控制通道保持同一标识
        (config.get("server") or {})["agent_id"] = _load_agent_id(state_dir)
        reporter = build_reporter(config, config_dir)
        try:
            outbox = Outbox(state_dir, seal_secret=str(server.get("token") or "") or None)
        except TypeError:
            # 旧版 agent_extras.Outbox 只接受 state_dir：明文缓存继续工作
            outbox = Outbox(state_dir)
        backoffs = SourceBackoff(interval)
        # 可被远程配置热更新的运行态（控制线程写、采集主循环读）
        runtime = {"config": config, "interval": interval}
        print(
            f"[INFO] Agent 启动: 上报地址={reporter.endpoint} 主机={reporter.host} "
            f"间隔={interval}s 单轮上限={max_bytes} 字节/{max_events} 事件 "
            f"HTTP 超时={reporter.timeout}s 版本={AGENT_VERSION} 加密上报={'开启' if reporter.enveloper is not None else '关闭'}"
        )
        print(f"[INFO] 单实例锁：{lock.path}")

        def _apply_remote(remote: dict, version: int) -> None:
            base = runtime["config"]
            merged = apply_remote_config(base, remote)
            runtime["config"] = merged
            runtime["interval"] = max(1, _as_int((merged.get("server") or {}).get("interval", runtime["interval"]), runtime["interval"], 1))
            print(f"[INFO] 已应用远程配置 v{version}：源={len(merged.get('sources', []))} 间隔={runtime['interval']}s")

        # 控制通道：心跳 + 拉取服务端指令 + 在本机执行防火墙封禁/解封并回报；
        # 同时上报资产/端口、应用远程配置、支持自升级。默认开启，失败不影响日志采集。
        if (config.get("server") or {}).get("control_enabled", True):
            try:
                control = ControlLoop(
                    url=url,
                    token=str(server.get("token") or ""),
                    hostname=reporter.host,
                    state_dir=state_dir,
                    version=str(server.get("version") or AGENT_VERSION),
                    interval=float((config.get("server") or {}).get("control_interval", 5)),
                    on_config=_apply_remote,
                )
                control.start()
                print(f"[INFO] 控制通道已启动，agent_id={control.agent_id}")
            except Exception as exc:  # noqa: BLE001 - 控制通道初始化失败不应阻止日志采集
                print(f"[WARN] 控制通道启动失败（仅影响远程指令）：{exc}", file=sys.stderr)

        while True:
            try:
                # 先补传上次断网缓存的批次，再采集新日志
                if outbox.count() > 0:
                    flushed = outbox.flush(reporter)
                    if flushed:
                        print(f"[INFO] 已补传本地缓存 {flushed} 条日志")
                count = collect_once(
                    runtime["config"], state, reporter, backoffs, max_bytes, max_events, outbox=outbox
                )
                if count > 0:
                    print(f"[INFO] {datetime.now(timezone.utc).isoformat()} 已上报 {count} 条日志")
                elif count < 0:
                    print("[WARN] 本轮所有源均失败，按各源退避时间重试", file=sys.stderr)
            except KeyboardInterrupt:
                raise
            except Exception:  # noqa: BLE001 - 采集轮次异常不退出，打印堆栈后继续
                print("[ERROR] 采集轮次异常（继续运行，下轮自动重试）：", file=sys.stderr)
                traceback.print_exc()
            if args.once:
                return 0
            time.sleep(backoffs.sleep_seconds(runtime["interval"], time.monotonic()))
    except KeyboardInterrupt:
        print("[INFO] 收到退出信号，Agent 停止")
        return 0
    finally:
        try:
            if control is not None:
                control.stop()
        except Exception:  # noqa: BLE001 - 收尾失败不影响正常退出
            pass
        if reporter is not None:
            reporter.close()
        lock.release()


if __name__ == "__main__":
    sys.exit(main())
