#!/usr/bin/env python3
"""Mini SIEM 采集 Agent：采集 Linux 日志文件与 Windows 事件日志并上报到服务端。

特点：
1. 仅依赖 Python 3.9+ 标准库（Windows 事件日志采集需要 pywin32）；
2. 通过状态文件记录读取偏移量，**上报成功后才推进游标**，服务端不可达时
   下轮从同一位置重试，不丢日志（最多重复上报一个批次）；状态文件原子写入，
   损坏时自动备份为 .broken 并从零重采；
3. 支持日志轮转（文件被截断或 inode 变化时自动从头读取）；
4. 单批体积超限（服务端 413）时自动拆半重发；可重试错误按指数退避，连续
   失败时上报间隔自动拉长到最长 300 秒。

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
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

try:  # YAML 为可选依赖，缺失时使用 JSON 配置
    import yaml
except ImportError:  # pragma: no cover
    yaml = None

DEFAULT_STATE_DIR = Path(__file__).resolve().parent / "state"


# ---------------------------------------------------------------- 配置


def load_config(path: str) -> dict:
    """加载 Agent 配置文件（YAML 或 JSON）。"""
    text = Path(path).read_text(encoding="utf-8")
    if yaml is not None:
        return yaml.safe_load(text)
    return json.loads(text)


class AgentState:
    """采集进度状态：记录每个日志源的读取位置与 Windows 事件记录号。"""

    def __init__(self, state_dir: Path) -> None:
        """加载本地状态文件；文件损坏时重命名备份并从空状态继续。"""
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
        """读取某个日志源的状态。"""
        return self.data.get(key, {})

    def set(self, key: str, value: dict) -> None:
        """更新某个日志源的状态并原子落盘（写入临时文件后 os.replace）。"""
        self.data[key] = value
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + ".tmp")
        tmp.write_text(json.dumps(self.data, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, self.path)


# ---------------------------------------------------------------- 上报


class SendError(Exception):
    """上报失败；``retryable`` 为 False 表示当前批次无法通过重试解决（如体积超限）。"""

    def __init__(self, message: str, retryable: bool = True, split: bool = False) -> None:
        """记录失败原因与处理建议。"""
        super().__init__(message)
        self.retryable = retryable
        self.split = split


class Reporter:
    """负责把采集到的事件批量推送到 Mini SIEM 服务端（仅用标准库，无第三方依赖）。"""

    def __init__(self, url: str, token: str, host: str, batch_size: int = 500) -> None:
        """初始化上报地址与鉴权信息。"""
        self.endpoint = url.rstrip("/") + "/api/v1/ingest"
        self.token = token
        self.host = host
        self.batch_size = batch_size
        self.timeout = 30

    def close(self) -> None:
        """预留的收尾钩子（urllib 无连接池，无需额外释放）。"""

    def send(self, source_type: str, events: list[dict]) -> int:
        """批量上报事件，返回成功上报的条数。

        失败时抛出 SendError；调用方必须在成功后才推进本地读取偏移，
        否则「先记偏移、后上报」会在上报失败时永久丢日志。
        """
        if not events:
            return 0
        payload = json.dumps(
            {"host": self.host, "source_type": source_type, "events": events},
            ensure_ascii=False,
        ).encode("utf-8")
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
            if exc.code == 429:
                raise SendError(f"服务端限流（429）：{detail}", retryable=False) from exc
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


def read_new_lines(state: AgentState, source: dict) -> tuple[list[str], list[int], dict]:
    """增量读取文本日志文件的新增行（支持日志轮转）。

    返回 (新增行, 每行结束后的文件偏移, 新游标)，**不落盘**——游标必须在
    对应批次上报成功后才保存，否则上报失败时日志会被永久跳过。
    """
    path = Path(source["path"])
    key = source["name"]
    stat = path.stat()
    prev = state.get(key)
    offset = prev.get("offset", 0)
    inode = prev.get("inode")

    # 文件被轮转或截断时从头读取
    current_inode = getattr(stat, "st_ino", None)
    if inode is not None and current_inode is not None and inode != current_inode:
        offset = 0
    if stat.st_size < offset:
        offset = 0

    lines: list[str] = []
    offsets: list[int] = []
    with path.open("r", encoding=source.get("encoding", "utf-8"), errors="ignore") as fh:
        fh.seek(offset)
        # 注意：不能用 for line in fh —— 迭代期间 fh.tell() 会抛
        # OSError("telling position disabled by next() call")，必须显式 readline()
        while True:
            line = fh.readline()
            if not line:
                break
            end = fh.tell()
            if line.strip():
                lines.append(line.rstrip("\n"))
                offsets.append(end)

    return lines, offsets, {"path": str(path), "inode": current_inode}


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


def read_windows_events(state: AgentState, source: dict) -> tuple[list[dict], dict]:
    """读取 Windows 事件日志（Security/System 等频道）中新增的事件。

    返回 (事件列表, 新游标)，同样**不落盘**，由调用方在上报成功后保存。
    """
    try:
        import win32evtlog  # type: ignore
    except ImportError:
        print("[WARN] 未安装 pywin32，跳过 Windows 事件日志采集（pip install pywin32）", file=sys.stderr)
        return [], {}

    channel = source.get("windows_event_log", "Security")
    event_ids = source.get("event_ids") or []
    key = source["name"]
    last_record = state.get(key).get("last_record_id", 0)

    xpath = "*"
    if event_ids:
        xpath = "*[System[(" + " or ".join(f"EventID={eid}" for eid in event_ids) + ")]]"

    flags = win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection
    handle = win32evtlog.EvtQuery(channel, flags, xpath)
    events: list[dict] = []
    max_record = last_record

    while True:
        batch = win32evtlog.EvtNext(handle, 64)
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
                max_record = max(max_record, record_id)
            if parsed:
                events.append(parsed)
        if stop:
            break

    cursor: dict = {}
    if max_record > last_record:
        cursor = {"last_record_id": max_record}
    return list(reversed(events)), cursor


def parse_windows_xml(xml_str: str, channel: str) -> tuple[dict | None, int]:
    """解析 Windows 事件 XML，返回 (归一化事件字段, 记录号)。"""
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


# ---------------------------------------------------------------- 主循环


def send_batch(
    reporter: Reporter,
    source_type: str,
    chunk: list[dict],
    depth: int = 0,
    max_attempts: int = 3,
) -> int:
    """上报一批事件：可重试错误按指数退避重试，体积超限时拆半重发。

    返回成功上报的条数；最终失败时抛出最后一次的 SendError，
    由调用方决定是否保留游标留待下轮重试。
    """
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
            delay = min(2 ** (attempts - 1), 30)
            print(f"[WARN] 上报失败（{exc}），{delay} 秒后重试（第 {attempts}/{max_attempts} 次）", file=sys.stderr)
            time.sleep(delay)


def collect_once(config: dict, state: AgentState, reporter: Reporter) -> int:
    """执行一轮采集并上报，返回本轮上报的事件总数。

    游标只在上报成功后推进：任何一批失败就停在该批之前，
    下轮从同一位置重试，不会丢日志（代价是最多重复上报一个批次）。
    全部源都失败时返回 -1，调用方据此退避而不是按固定间隔空转。
    """
    total = 0
    failed = False
    for source in config.get("sources", []):
        if not source.get("enabled", True):
            continue
        name = source.get("name", "?")
        source_type = source.get("source_type", "syslog")
        payload: list[dict] = []
        offsets: list[int] = []
        cursor: dict = {}
        is_windows = bool(source.get("windows_event_log"))
        try:
            if is_windows:
                events, cursor = read_windows_events(state, source)
                payload = [
                    {"raw": e["message"], "timestamp": e.get("timestamp"), "fields": e} for e in events
                ]
            else:
                lines, offsets, cursor = read_new_lines(state, source)
                payload = [{"raw": line} for line in lines]
        except OSError as exc:
            print(f"[ERROR] 读取 {name} 失败: {exc}", file=sys.stderr)
            failed = True
            continue

        if not payload:
            continue
        batch_size = max(1, reporter.batch_size)
        for index in range(0, len(payload), batch_size):
            chunk = payload[index : index + batch_size]
            try:
                total += send_batch(reporter, source_type, chunk)
            except SendError as exc:
                failed = True
                print(
                    f"[ERROR] {name} 第 {index // batch_size + 1} 批（{len(chunk)} 条）上报失败：{exc}；"
                    "本批及之后的内容保留游标，下轮重试",
                    file=sys.stderr,
                )
                break
            # 每批成功后立即推进游标，避免「整源失败导致已成功批次重复上报」
            if is_windows:
                if cursor:
                    state.set(name, cursor)
            else:
                last = index + len(chunk) - 1
                state.set(name, {**cursor, "offset": offsets[last]})
    return -1 if failed and total == 0 else total


def build_reporter(config: dict) -> Reporter:
    """根据配置构造上报器。"""
    server = config.get("server", {})
    host = server.get("host") or socket.gethostname()
    return Reporter(
        url=server.get("url", "http://127.0.0.1:8000"),
        token=server.get("token", ""),
        host=host,
        batch_size=int(server.get("batch_size", 500)),
    )


def main() -> int:
    """命令行入口：解析参数并启动采集循环。"""
    parser = argparse.ArgumentParser(description="Mini SIEM 日志采集 Agent")
    parser.add_argument("--config", default="config.yml", help="配置文件路径")
    parser.add_argument("--once", action="store_true", help="仅采集一轮后退出")
    parser.add_argument("--state-dir", default=str(DEFAULT_STATE_DIR), help="状态文件目录")
    args = parser.parse_args()

    config = load_config(args.config)
    if not isinstance(config, dict):
        print("[ERROR] 配置文件顶层必须是键值表（server / sources）", file=sys.stderr)
        return 2
    state = AgentState(Path(args.state_dir))
    reporter = build_reporter(config)
    interval = max(1, int(config.get("server", {}).get("interval", 5)))
    backoff = interval

    print(f"[INFO] Agent 启动: 上报地址={reporter.endpoint} 主机={reporter.host} 间隔={interval}s")
    try:
        while True:
            try:
                count = collect_once(config, state, reporter)
                if count > 0:
                    print(f"[INFO] {datetime.now(timezone.utc).isoformat()} 已上报 {count} 条日志")
                    backoff = interval
                elif count < 0:
                    # 服务端不可达或限流：指数退避，避免固定间隔高频重试
                    backoff = min(backoff * 2, 300)
                    print(f"[WARN] 本轮全部上报失败，{backoff} 秒后重试", file=sys.stderr)
            except KeyboardInterrupt:
                raise
            except Exception as exc:  # 采集异常不退出，下一轮自动重试
                print(f"[ERROR] 采集轮次异常: {exc}", file=sys.stderr)
            if args.once:
                return 0
            time.sleep(backoff)
    except KeyboardInterrupt:
        print("[INFO] 收到退出信号，Agent 停止")
        return 0
    finally:
        reporter.close()


if __name__ == "__main__":
    sys.exit(main())
