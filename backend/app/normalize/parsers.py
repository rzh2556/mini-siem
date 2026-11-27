"""日志归一化解析器：把 Nginx/Apache/SSH/Windows/Syslog 等原始日志解析为统一的 LogEvent。

设计要点：
1. 所有解析函数只负责“原始文本 -> 字段字典”，字段组装统一由 build_event 完成；
2. 解析失败不抛异常，而是退化为只保留 raw/message 的通用事件，保证日志不丢；
3. url 字段保留原始请求串，query 字段保存 URL 解码后的请求串，便于规则检测编码后的攻击载荷。
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import unquote, urlsplit
from zoneinfo import ZoneInfo

from app.config import settings
from app.models.schemas import LogEvent
from app.utils.net import extract_ips, is_valid_ip


def _resolve_local_tz():
    """解析日志本地时区，缺少时区数据库时退化为固定 UTC+8。"""
    try:
        return ZoneInfo(settings.local_timezone)
    except Exception:  # noqa: BLE001 - 精简镜像/Windows 可能缺少 tzdata
        return timezone(timedelta(hours=8))


# 无时区信息的日志时间按该时区解释（配置项 LOCAL_TIMEZONE，默认 Asia/Shanghai）。
# 之前直接按 UTC 打标、又按上海时区判断时段，会把非工作时间登录规则整体反转。
LOCAL_TZ = _resolve_local_tz()

# 单条日志参与正则解析的最大字符数。正常日志远小于此值；超过说明是异常/恶意超长行，
# 截断后再解析可以避免个别正则（如 PAM 失败行）在超长输入上退化成 O(n²) 拖垮摄入。
MAX_PARSE_CHARS = 8192
# raw 字段入库上限：既保留足够上下文，又避免单条日志撑爆数据库/索引。
MAX_RAW_CHARS = 16384

# ---------------- 正则定义 ----------------

# Nginx/Apache 通用访问日志: combined 格式
ACCESS_RE = re.compile(
    r'^(?P<src_ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] '
    r'"(?P<method>[A-Za-z]+) (?P<request>[^"]*?)(?: (?P<proto>HTTP/[\d.]+))?" '
    r'(?P<status>\d{3}) (?P<size>\S+)'
    r'(?: "(?P<referer>[^"]*)" "(?P<ua>[^"]*)")?'
)

# 简化格式（无 referer/ua）
ACCESS_SIMPLE_RE = re.compile(
    r'^(?P<src_ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] '
    r'"(?P<method>[A-Za-z]+) (?P<request>[^"]*?)" (?P<status>\d{3}) (?P<size>\S+)'
)

# Nginx error log 主体。client/server/request 单独提取：
# 原先用一条带 3 个可选分组的正则，惰性 ``.*?`` 配合末尾 ``.*$`` 会让可选组永远不匹配，
# 导致 client/server/request 全部丢失（message 退化成整行）。拆开后既正确又是线性复杂度。
NGINX_ERROR_RE = re.compile(
    r"^(?P<ts>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}) \[(?P<level>\w+)\] (?P<pid>\d+)#\d+: "
    r"(?:\*\d+ )?(?P<message>.*)$"
)
NGINX_CLIENT_RE = re.compile(r", client: (?P<src_ip>[^,\s]+)")
NGINX_SERVER_RE = re.compile(r", server: (?P<server>[^,\s]+)")
NGINX_REQUEST_RE = re.compile(r', request: "(?P<request>[^"]*)"')

# Apache error log
APACHE_ERROR_RE = re.compile(
    r"^\[(?P<ts>\w{3} \w{3} \d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)? \d{4})\] "
    r"\[(?P<module>[\w:]+)\] \[pid (?P<pid>\d+)\](?: \[client (?P<src_ip>[^\]:]+)(?::\d+)?\])? (?P<message>.*)$"
)

# SSH 认证相关
SSH_FAILED_RE = re.compile(
    r"Failed (?P<method>password|publickey|none) for (?:invalid user )?(?P<user>\S+) from (?P<src_ip>\S+) port (?P<port>\d+)"
)
SSH_ACCEPTED_RE = re.compile(
    r"Accepted (?P<method>password|publickey|keyboard-interactive/\S+) for (?P<user>\S+) from (?P<src_ip>\S+) port (?P<port>\d+)"
)
SSH_INVALID_USER_RE = re.compile(r"Invalid user (?P<user>\S+) from (?P<src_ip>\S+) port (?P<port>\d+)?")
# pam_unix 失败行形如：
#   authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=1.2.3.4  user=root
# 曾经用 ``.*?(?:rhost=(\S+))?.*?user=(\S+)`` 一条正则同时做判定与取值，两个惰性 ``.*?``
# 加上可选分组会在不匹配的行上退化成 O(n²)（实测 16k 字符行需 0.74s，8000 行即 1.6 小时）。
# 这里拆成「线性判定 + 两个独立字段提取」，总代价是三次线性扫描。
SSH_PAM_FAIL_RE = re.compile(r"authentication failure;")
SSH_PAM_RHOST_RE = re.compile(r"(?:^|\s)rhost=(\S+)")
SSH_PAM_USER_RE = re.compile(r"(?:^|\s)user=(\S+)")
SSH_DISCONNECT_RE = re.compile(
    r"(?:Disconnected from|Connection closed by|Received disconnect from) (?:authenticating user (?P<user>\S+) )?(?P<src_ip>\S+) port (?P<port>\d+)"
)
SUDO_RE = re.compile(
    r"^(?P<user>\S+) : .*?USER=(?P<target>\S+) ; COMMAND=(?P<command>.+)$"
)

# Syslog RFC3164 / RFC5424
SYSLOG_RFC3164_RE = re.compile(
    r"^(?P<ts>\w{3}\s+\d{1,2} \d{2}:\d{2}:\d{2}) (?P<host>\S+) (?P<process>[\w\-/\.]+)(?:\[(?P<pid>\d+)\])?: ?(?P<message>.*)$"
)
SYSLOG_RFC5424_RE = re.compile(
    r"^<(?P<pri>\d+)>(?P<ver>\d) (?P<ts>\S+) (?P<host>\S+) (?P<app>\S+) (?P<procid>\S+) (?P<msgid>\S+) ?(?:- |(?P<structured>\[.*?\]))?(?P<message>.*)$"
)

LEVEL_NUM_MAP = {
    "0": "critical", "1": "critical", "2": "error", "3": "warning",
    "4": "info", "5": "info", "6": "info", "7": "info",
}

WINDOWS_LEVEL_MAP = {
    1: "critical", 2: "error", 3: "warning", 4: "info", 5: "info",
    "critical": "critical", "error": "error", "warning": "warning", "information": "info",
    "info": "info", "verbose": "info",
}

NGINX_LEVEL_MAP = {
    "emerg": "critical", "alert": "critical", "crit": "critical",
    "error": "error", "warn": "warning", "notice": "info", "info": "info", "debug": "info",
}


def parse_ts(value: str) -> datetime:
    """解析多种日志时间格式，失败时回退为当前 UTC 时间。"""
    value = (value or "").strip()
    # ISO8601 的 Z 后缀表示 UTC；原先直接吃 "%Y-%m-%dT%H:%M:%SZ" 得到 naive 时间，
    # 再按 LOCAL_TZ 打标会把 UTC 日志整体偏移 +8h，这里统一改写成 +0000 再交给 %z 处理。
    if len(value) > 10 and value.endswith("Z") and "T" in value:
        value = value[:-1] + "+0000"
    formats = (
        "%d/%b/%Y:%H:%M:%S %z",
        "%Y/%m/%d %H:%M:%S",
        "%b %d %H:%M:%S",
        "%a %b %d %H:%M:%S %Y",
        "%a %b %d %H:%M:%S.%f %Y",
        "%Y-%m-%dT%H:%M:%S.%f%z",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%d %H:%M:%S",
    )
    for fmt in formats:
        try:
            dt = datetime.strptime(value, fmt)
        except ValueError:
            continue
        if dt.tzinfo is None:
            if "%Y" not in fmt:
                dt = dt.replace(year=datetime.now(LOCAL_TZ).year)
            dt = dt.replace(tzinfo=LOCAL_TZ)
        return dt.astimezone(timezone.utc)
    return datetime.now(timezone.utc)


def safe_int(value: Any) -> int | None:
    """把任意值安全转换成 int，失败返回 None。"""
    if value is None or value == "-":
        return None
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def normalize_level(value: Any) -> str:
    """把各种来源的等级表示统一成 critical/error/warning/info。

    兼容 Windows 事件 Level(1-5)、syslog 数字等级(0-7)、文本等级字符串。
    """
    if isinstance(value, str) and not value.strip().isdigit():
        mapped = WINDOWS_LEVEL_MAP.get(value.strip().lower())
        return mapped or value.strip().lower() or "info"
    number = safe_int(value)
    if number is None:
        return "info"
    if 1 <= number <= 5:
        return WINDOWS_LEVEL_MAP.get(number, "info")
    return LEVEL_NUM_MAP.get(str(number), "info")


def split_request(request: str) -> dict[str, str | None]:
    """拆分请求串为 path(带查询串) 与 path_only 两部分。"""
    if not request:
        return {"url": None, "path": None}
    try:
        parts = urlsplit(request if request.startswith("/") or "://" in request else "/" + request)
        full = parts.path + ("?" + parts.query if parts.query else "")
        return {"url": full, "path": parts.path or None}
    except ValueError:
        # 畸形请求串（例如未闭合的 IPv6 字面量 ``http://[::1``）会让 urlsplit 抛错，
        # 这里降级为原样保留，避免整条日志因解析异常被丢弃。
        return {"url": request, "path": None}


def parse_access_log(line: str) -> dict[str, Any]:
    """解析 Nginx/Apache 访问日志（combined 或 simplified 格式）。"""
    match = ACCESS_RE.match(line) or ACCESS_SIMPLE_RE.match(line)
    if not match:
        return {}
    data = match.groupdict()
    req = split_request(data.get("request") or "")
    status = safe_int(data.get("status"))
    level = "info"
    if status and status >= 500:
        level = "error"
    elif status and status >= 400:
        level = "warning"
    fields: dict[str, Any] = {
        "timestamp": parse_ts(data.get("ts", "")),
        "src_ip": data.get("src_ip"),
        "user": None if data.get("user") in (None, "-") else data["user"],
        "method": (data.get("method") or "").upper() or None,
        "url": req["url"],
        "path": req["path"],
        "query": unquote(req["url"] or "") or None,
        "status_code": status,
        "user_agent": data.get("ua") or None,
        "level": level,
        "message": line.strip(),
    }
    if not is_valid_ip(fields["src_ip"]):
        fields["src_ip"] = None
    return fields


_HTTP_METHOD_RE = re.compile(r"^[A-Z]{3,8}$")


def _split_request_line(text: str) -> tuple[str | None, dict[str, str | None]]:
    """把 ``GET /a?b=1 HTTP/1.1`` 这类完整请求行拆成 (method, split_request(path))。

    nginx error.log 的 ``request:`` 是完整请求行，直接交给 split_request 会把
    "GET /a HTTP/1.1" 整体当成路径。access 日志里的 request 已由正则去掉方法，
    所以只在这类带方法的场景使用。
    """
    parts = text.split(" ")
    if len(parts) >= 2 and _HTTP_METHOD_RE.match(parts[0]):
        return parts[0], split_request(parts[1])
    return None, split_request(text)


def parse_nginx_error(line: str) -> dict[str, Any]:
    """解析 Nginx error.log。"""
    match = NGINX_ERROR_RE.match(line)
    if not match:
        return {}
    data = match.groupdict()
    message = data.get("message") or ""
    client = NGINX_CLIENT_RE.search(message)
    request = NGINX_REQUEST_RE.search(message)
    method, req = _split_request_line(request.group("request") if request else "")
    # 去掉 message 尾部的 ", client: …"、", server: …"、", request: …" 装饰，只留人读主体
    cleaned = NGINX_REQUEST_RE.sub("", NGINX_SERVER_RE.sub("", NGINX_CLIENT_RE.sub("", message))).strip()
    return {
        "timestamp": parse_ts(data.get("ts", "")),
        "src_ip": client.group("src_ip") if client and is_valid_ip(client.group("src_ip")) else None,
        "level": NGINX_LEVEL_MAP.get((data.get("level") or "").lower(), "warning"),
        "method": method,
        "url": req["url"],
        "path": req["path"],
        "query": unquote(req["url"] or "") or None,
        "process": "nginx",
        "message": cleaned or line.strip(),
    }


def parse_apache_error(line: str) -> dict[str, Any]:
    """解析 Apache error.log。"""
    match = APACHE_ERROR_RE.match(line)
    if not match:
        return {}
    data = match.groupdict()
    src_ip = data.get("src_ip")
    if src_ip and not is_valid_ip(src_ip):
        ips = extract_ips(data.get("message", ""))
        src_ip = ips[0] if ips else None
    return {
        "timestamp": parse_ts(data.get("ts", "")),
        "src_ip": src_ip if is_valid_ip(src_ip) else None,
        "level": "error" if "error" in (data.get("module") or "") else "warning",
        "process": "apache",
        "message": data.get("message", line.strip()),
    }


def parse_ssh(line: str) -> dict[str, Any]:
    """解析 Linux 认证日志（/var/log/secure、auth.log 中的 sshd/sudo/systemd-logind）。"""
    ts_match = re.match(r"^(?P<ts>\w{3}\s+\d{1,2} \d{2}:\d{2}:\d{2}) (?P<host>\S+) (?P<proc>[\w\-/\.]+)(?:\[(?P<pid>\d+)\])?: ?(?P<body>.*)$", line)
    ts = parse_ts(ts_match.group("ts")) if ts_match else datetime.now(timezone.utc)
    body = ts_match.group("body") if ts_match else line
    process = ts_match.group("proc") if ts_match else "sshd"

    result: dict[str, Any] = {
        "timestamp": ts,
        "process": process,
        "message": body,
        "level": "info",
    }

    if match := SSH_FAILED_RE.search(body):
        result.update(
            src_ip=match.group("src_ip"),
            user=match.group("user"),
            src_port=safe_int(match.group("port")),
            level="warning",
            tags=["auth.failed"],
        )
    elif match := SSH_ACCEPTED_RE.search(body):
        result.update(
            src_ip=match.group("src_ip"),
            user=match.group("user"),
            src_port=safe_int(match.group("port")),
            tags=["auth.success"],
        )
    elif match := SSH_INVALID_USER_RE.search(body):
        result.update(
            src_ip=match.group("src_ip"),
            user=match.group("user"),
            src_port=safe_int(match.group("port")),
            level="warning",
            tags=["auth.invalid_user"],
        )
    elif SUDO_RE.search(body):
        match = SUDO_RE.search(body)
        result.update(
            user=match.group("user"),
            command=match.group("command"),
            tags=["sudo"],
            level="warning" if "authentication failure" in body.lower() else "info",
        )
    elif SSH_PAM_FAIL_RE.search(body):
        rhost = SSH_PAM_RHOST_RE.search(body)
        pam_user = SSH_PAM_USER_RE.search(body)
        # rhost= 后面可能为空（本地登录），此时不写入 src_ip，交给后续 IP 校验兜底
        if rhost:
            result["src_ip"] = rhost.group(1)
        if pam_user:
            result["user"] = pam_user.group(1)
        result["level"] = "warning"
        result["tags"] = ["auth.failed"]
    elif match := SSH_DISCONNECT_RE.search(body):
        result.update(src_ip=match.group("src_ip"), src_port=safe_int(match.group("port")), user=match.group("user"))

    if result.get("src_ip") and not is_valid_ip(result["src_ip"]):
        result["src_ip"] = None
    if result.get("host") is None and ts_match:
        result["host"] = ts_match.group("host")
    return result


def parse_syslog(line: str) -> dict[str, Any]:
    """解析通用 syslog 文本（RFC3164 / RFC5424）。"""
    if match := SYSLOG_RFC5424_RE.match(line):
        data = match.groupdict()
        pri = safe_int(data.get("pri")) or 13
        return {
            "timestamp": parse_ts(data.get("ts", "")),
            "host": data.get("host"),
            "process": data.get("app"),
            "level": LEVEL_NUM_MAP.get(str(pri % 8), "info"),
            "message": data.get("message", "").strip() or line.strip(),
        }
    if match := SYSLOG_RFC3164_RE.match(line):
        data = match.groupdict()
        return {
            "timestamp": parse_ts(data.get("ts", "")),
            "host": data.get("host"),
            "process": data.get("process"),
            "message": data.get("message", "").strip(),
        }
    ips = extract_ips(line)
    return {
        "timestamp": datetime.now(timezone.utc),
        "src_ip": ips[0] if ips else None,
        "message": line.strip(),
    }


# ---------------- Windows 事件 XML 提取 ----------------
# 上传的 .xml/.txt 文本日志没有采集端结构化字段，只有原始 XML。这里用正则做轻量提取：
# 不引入额外 XML 解析依赖，畸形片段也不会抛异常，取不到的字段留空由上层兜底。
WINDOWS_XML_SIMPLE: dict[str, re.Pattern[str]] = {
    "event_id": re.compile(r"<EventID[^>]*>\s*(\d+)\s*</EventID>", re.IGNORECASE),
    "channel": re.compile(r"<Channel>\s*([^<]+?)\s*</Channel>", re.IGNORECASE),
    "host": re.compile(r"<Computer>\s*([^<]+?)\s*</Computer>", re.IGNORECASE),
    "level": re.compile(r"<Level>\s*(\d+)\s*</Level>", re.IGNORECASE),
}
WINDOWS_XML_DATA: dict[str, re.Pattern[str]] = {
    "user": re.compile(
        r'<Data Name="(?:TargetUserName|SubjectUserName|AccountName|MemberName)">\s*([^<]+?)\s*</Data>',
        re.IGNORECASE,
    ),
    "src_ip": re.compile(
        r'<Data Name="(?:IpAddress|SourceNetworkAddress|ClientAddress|SourceAddress)">\s*([^<]+?)\s*</Data>',
        re.IGNORECASE,
    ),
    "process": re.compile(
        r'<Data Name="(?:NewProcessName|Image|ProcessName)">\s*([^<]+?)\s*</Data>', re.IGNORECASE
    ),
    "command": re.compile(
        r'<Data Name="(?:CommandLine|ProcessCommandLine)">\s*([^<]+?)\s*</Data>', re.IGNORECASE
    ),
}


def parse_windows_xml(raw: str) -> dict[str, Any]:
    """从 Windows 事件 XML 文本中提取关键字段；不是 XML 时返回空表。"""
    if not raw or "<" not in raw:
        return {}
    found: dict[str, Any] = {}
    for key, pattern in WINDOWS_XML_SIMPLE.items():
        match = pattern.search(raw)
        if match:
            found[key] = match.group(1)
    for key, pattern in WINDOWS_XML_DATA.items():
        match = pattern.search(raw)
        if match:
            value = match.group(1).strip()
            if value and value != "-":
                found[key] = value
    return found


def parse_windows(fields: dict[str, Any], raw: str) -> dict[str, Any]:
    """解析 Windows 事件日志（采集端结构化字段优先，上传原始 XML 时用轻量提取补齐）。"""
    # 页面上传的 Windows XML 没有结构化字段，不补这一步就只能得到 raw + message，
    # event_id/user/src_ip 全空，基于事件 ID 的内置规则一条都不会命中。
    xml_fields = parse_windows_xml(raw)
    if xml_fields:
        fields = {**xml_fields, **{k: v for k, v in fields.items() if v not in (None, "")}}
    level = fields.get("level")
    if isinstance(level, str) and level.isdigit():
        level = int(level)
    event_id = safe_int(fields.get("event_id"))
    src_ip = fields.get("src_ip") or fields.get("IpAddress") or fields.get("ip_address")
    if src_ip in ("-", "::1", "127.0.0.1"):
        src_ip = None if src_ip == "-" else src_ip
    if src_ip and not is_valid_ip(src_ip):
        ips = extract_ips(str(fields.get("message", "")) + " " + raw)
        src_ip = ips[0] if ips else None

    # 依据常见安全事件 ID 推断严重级别
    if level is None:
        if event_id in (1102, 4625, 4719, 4720, 4728, 4732, 4756, 4697):
            level = "warning"
        else:
            level = "info"

    return {
        "timestamp": parse_ts(str(fields.get("timestamp", ""))),
        "host": fields.get("host"),
        "channel": fields.get("channel"),
        "event_id": event_id,
        "level": WINDOWS_LEVEL_MAP.get(level, "info"),
        "user": fields.get("user") or fields.get("TargetUserName") or fields.get("SubjectUserName"),
        "src_ip": src_ip,
        "process": fields.get("process") or fields.get("process_name") or fields.get("NewProcessName"),
        "command": fields.get("command") or fields.get("command_line") or fields.get("ProcessCommandLine"),
        "message": str(fields.get("message", raw))[:8000],
        "tags": fields.get("tags", []),
    }


# ---------------- 网络与安全设备日志 ----------------

# CEF（Common Event Format）：CEF:0|厂商|产品|版本|事件签名|事件名|严重度|扩展键值对
CEF_RE = re.compile(
    r"^CEF:(?P<cef_version>\d+)\|(?P<vendor>[^|]*)\|(?P<product>[^|]*)\|(?P<version>[^|]*)\|"
    r"(?P<signature>[^|]*)\|(?P<name>[^|]*)\|(?P<severity>[^|]*)\|(?P<extension>.*)$"
)
# CEF 扩展字段：key=value。value 允许含空格（如 msg=SQL injection attempt），
# 因此用「下一个 key= 之前的所有内容」作为 value，而不是遇到空格就截断。
# 注意不能用 `(?:^|\s)` 做前导：那样会把分隔用的空格吞掉，导致相邻字段漏匹配。
CEF_KEY_SPLIT_RE = re.compile(r"(?<!\S)([A-Za-z][\w.]*)=")

# LEEF（Log Event Extended Format）：LEEF:1.0|厂商|产品|版本|事件ID|分隔符|键值对
# 分隔符是「第 6 个竖线之后的第一个字符」，所以要用捕获组把它取出来。
LEEF_RE = re.compile(
    r"^LEEF:(?P<version>[\d.]+)\|(?P<vendor>[^|]*)\|(?P<product>[^|]*)\|"
    r"(?P<leef_version>[^|]*)\|(?P<event_id>[^|]*)\|(?P<sep>.)(?P<body>.*)$"
)

# Snort / Suricata 快速日志：`[**] [1:1000001:1] msg [**] [Classification: x] [Priority: 1] {TCP} 1.2.3.4:80 -> 5.6.7.8:443`
IDS_RE = re.compile(
    r"\[\*\*\]\s*\[(?P<sid>[\d:]+)\]\s*(?P<msg>.*?)\s*\[\*\*\]"
    r"(?:\s*\[Classification:\s*(?P<classification>[^\]]*)\])?"
    r"(?:\s*\[Priority:\s*(?P<priority>\d+)\])?"
    r"(?:\s*\{(?P<proto>\w+)\})?"
    r"(?:\s*(?P<src_ip>\d{1,3}(?:\.\d{1,3}){3})(?::(?P<src_port>\d+))?\s*->\s*"
    r"(?P<dst_ip>\d{1,3}(?:\.\d{1,3}){3})(?::(?P<dst_port>\d+))?)?"
)

# 防火墙：iptables / ufw 的典型拒绝行
# iptables: "IN=eth0 OUT= MAC=.. SRC=1.2.3.4 DST=5.6.7.8 LEN=60 PROTO=TCP SPT=1234 DPT=22"
FW_IPTABLES_RE = re.compile(
    r"(?:IN=(?P<in_if>\S*))?.*?SRC=(?P<src_ip>\d{1,3}(?:\.\d{1,3}){3})\s+"
    r"DST=(?P<dst_ip>\d{1,3}(?:\.\d{1,3}){3})"
    r".*?(?:PROTO=(?P<proto>\w+))?"
    r"(?:.*?SPT=(?P<src_port>\d+))?"
    r"(?:.*?DPT=(?P<dst_port>\d+))?"
)
# ufw: "[UFW BLOCK] IN=eth0 ... SRC=1.2.3.4 DST=5.6.7.8 ... PROTO=TCP SPT=1 DPT=22"
FW_UFW_RE = re.compile(r"\[UFW (?P<action>\w+)\].*$")
# pfsense / 通用：`filterlog: 5,,,1000000103,igb0,match,block,in,4,0x0,,64,...`
FW_ACTION_RE = re.compile(r"\b(block|deny|drop|allow|accept|reject)\b", re.IGNORECASE)

# Windows 安全日志之外的审计日志（Linux auditd）：type=SYSCALL msg=audit(1729000000.123:456): ...
# 只取记录类型与序号，具体字段（exe/comm/cmd/acct）在下面单独提取：
# 不同 audit 记录的字段顺序并不固定，用一条大正则同时抓多个字段很容易漏。
AUDITD_RE = re.compile(
    r"type=(?P<type>\w+)\s+msg=audit\((?P<ts>[\d.]+):(?P<seq>\d+)\)"
)

# 严重度映射：设备侧的 0-10 分或 high/medium/low 文本 -> 本项目的 level
LEVEL_BY_DEVICE_SEVERITY = {
    "0": "info", "1": "info", "2": "info", "3": "low",
    "4": "low", "5": "medium", "6": "medium", "7": "high",
    "8": "high", "9": "critical", "10": "critical",
    "unknown": "medium",
    "informational": "info", "info": "info", "low": "low", "medium": "medium",
    "high": "high", "critical": "critical", "very-high": "critical",
}


def parse_cef(line: str) -> dict[str, Any]:
    """解析 ArcSight CEF 格式（多数商业安全设备都支持导出）。"""
    match = CEF_RE.match(line.strip())
    if not match:
        return {}
    extension = match.group("extension") or ""
    ext: dict[str, str] = {}
    # 先找出所有 key= 的位置，再按位置切片取 value（value 内允许有空格）
    marks = list(CEF_KEY_SPLIT_RE.finditer(extension))
    for index, mark in enumerate(marks):
        start = mark.end()
        end = marks[index + 1].start() if index + 1 < len(marks) else len(extension)
        # CEF 转义：\| 与 \\ 需要还原为字面字符
        ext[mark.group(1)] = (
            extension[start:end].strip().replace("\\|", "|").replace("\\\\", "\\")
        )

    severity_text = (match.group("severity") or "").strip().lower()
    fields: dict[str, Any] = {
        "message": f"{match.group('name') or match.group('signature')}",
        "level": LEVEL_BY_DEVICE_SEVERITY.get(severity_text, "medium"),
    }
    # 常见扩展字段映射到统一字段。CEF 里 src/dst 是最常用的简写，
# 不同厂商还会用 sourceAddress/destinationAddress 等标准名，两者都要覆盖。
    for source_key, target in (
        ("src", "src_ip"), ("sourceAddress", "src_ip"),
        ("dst", "dst_ip"), ("dhost", "dst_ip"), ("destinationAddress", "dst_ip"),
        ("suser", "user"), ("spt", "src_port"), ("dpt", "dst_port"),
        ("request", "url"), ("deviceExternalId", "event_id"),
        ("cat", "channel"), ("app", "process"),
    ):
        if ext.get(source_key):
            fields[target] = ext[source_key]
    if ext.get("msg"):
        fields["message"] = ext["msg"]
    # 端口转成整数（字段类型不匹配会导致 LogEvent 校验失败）
    for port_key in ("src_port", "dst_port"):
        if fields.get(port_key):
            try:
                fields[port_key] = int(fields[port_key])
            except (TypeError, ValueError):
                fields.pop(port_key, None)
    if fields.get("src_ip") and not is_valid_ip(str(fields["src_ip"])):
        fields.pop("src_ip", None)
    if fields.get("dst_ip") and not is_valid_ip(str(fields["dst_ip"])):
        fields.pop("dst_ip", None)
    return fields


def parse_leef(line: str) -> dict[str, Any]:
    """解析 IBM QRadar LEEF 格式。"""
    match = LEEF_RE.match(line.strip())
    if not match:
        return {}
    sep = match.group("sep")
    body = match.group("body") or ""
    pairs: dict[str, str] = {}
    for chunk in body.split(sep):
        key, _, value = chunk.partition("=")
        if key and _:
            pairs[key.strip()] = value.strip()

    fields: dict[str, Any] = {
        "message": pairs.get("msg") or pairs.get("message") or match.group("event_id") or "",
        "level": LEVEL_BY_DEVICE_SEVERITY.get(
            str(pairs.get("sev") or pairs.get("severity") or "").lower(), "medium"
        ),
    }
    for source_key, target in (
        ("src", "src_ip"), ("dst", "dst_ip"), ("usrName", "user"),
        ("srcPort", "src_port"), ("dstPort", "dst_port"), ("identSrc", "src_ip"),
    ):
        if pairs.get(source_key):
            fields[target] = pairs[source_key]
    for port_key in ("src_port", "dst_port"):
        if fields.get(port_key):
            try:
                fields[port_key] = int(fields[port_key])
            except (TypeError, ValueError):
                fields.pop(port_key, None)
    if fields.get("src_ip") and not is_valid_ip(str(fields["src_ip"])):
        fields.pop("src_ip", None)
    return fields


def parse_ids(line: str) -> dict[str, Any]:
    """解析 Snort / Suricata fast 日志。

    优先级 1 最严重，映射到 critical；4 最轻。
    """
    match = IDS_RE.search(line)
    if not match:
        return {}
    priority = match.group("priority")
    level = "medium"
    if priority:
        level = {"1": "critical", "2": "high", "3": "medium", "4": "low"}.get(priority, "medium")
    fields: dict[str, Any] = {
        "message": (match.group("msg") or "").strip(),
        "level": level,
    }
    if match.group("src_ip"):
        fields["src_ip"] = match.group("src_ip")
    if match.group("dst_ip"):
        fields["dst_ip"] = match.group("dst_ip")
    for port_key, value in (("src_port", match.group("src_port")), ("dst_port", match.group("dst_port"))):
        if value:
            fields[port_key] = int(value)
    if match.group("sid"):
        # SID 是设备的规则标识，放进 event_id 便于按签名聚合
        sid = match.group("sid").split(":")[1] if ":" in match.group("sid") else match.group("sid")
        if sid.isdigit():
            fields["event_id"] = int(sid)
    if match.group("classification"):
        fields["channel"] = match.group("classification").strip()
    return fields


def parse_firewall(line: str) -> dict[str, Any]:
    """解析防火墙日志（iptables / ufw / pfsense 等）。"""
    fields: dict[str, Any] = {}
    action_match = FW_ACTION_RE.search(line)
    looks_like_firewall = "SRC=" in line or "[UFW " in line or "filterlog" in line
    if not looks_like_firewall:
        return {}

    if action_match:
        action = action_match.group(1).lower()
        blocked = action in ("block", "deny", "drop", "reject")
        fields["level"] = "medium" if blocked else "info"
        fields["message"] = f"防火墙{'拦截' if blocked else '放行'}流量"

    iptables_match = FW_IPTABLES_RE.search(line)
    if iptables_match:
        for key, target in (("src_ip", "src_ip"), ("dst_ip", "dst_ip")):
            value = iptables_match.group(key)
            if value and is_valid_ip(value):
                fields[target] = value
        for port_key in ("src_port", "dst_port"):
            value = iptables_match.group(port_key)
            if value:
                fields[port_key] = int(value)
        if iptables_match.group("proto"):
            fields["channel"] = iptables_match.group("proto")
    if "[UFW " in line and "message" not in fields:
        ufw_match = FW_UFW_RE.search(line)
        if ufw_match:
            fields["message"] = f"UFW {ufw_match.group('action')}"
            fields["level"] = "medium"
    return fields


def parse_auditd(line: str) -> dict[str, Any]:
    """解析 Linux auditd 记录（type=SYSCALL/USER_AUTH 等）。"""
    match = AUDITD_RE.search(line)
    if not match:
        return {}
    fields: dict[str, Any] = {
        "message": f"auditd {match.group('type')}",
        "channel": match.group("type"),
        "level": "info",
    }
    # 各字段单独提取：audit 记录里字段顺序不固定
    comm = re.search(r'\bcomm="?([^"\s]+)"?', line)
    if comm:
        fields["process"] = comm.group(1)
    # 命令优先用 cmd=，没有时退回 proctitle（hex 编码）
    cmd = re.search(r'\bcmd="?([^"]+)"?', line)
    if cmd:
        fields["command"] = cmd.group(1).strip()
    exe = re.search(r'\bexe="?([^"\s]+)"?', line)
    if exe and "process" not in fields:
        fields["process"] = exe.group(1).rsplit("/", 1)[-1]
    # USER_AUTH 类记录带 acct=
    acct = re.search(r'\bacct="?([^"\s]+)"?', line)
    if acct:
        fields["user"] = acct.group(1)
    if match.group("type") in ("USER_AUTH", "USER_LOGIN", "USER_ACCT"):
        fields["level"] = "low"
    if fields.get("command") or fields.get("process") in ("sudo", "su"):
        fields["level"] = "medium"
    return fields


def parse_security_device(line: str) -> dict[str, Any]:
    """安全设备日志统一入口：按格式特征依次尝试 CEF / LEEF / IDS / 防火墙 / auditd。

    顺序很关键：CEF/LEEF 的结构前缀最强，必须先判；防火墙的 ``SRC=`` 特征在
    CEF 扩展字段里也会出现，放到前面会把整条 CEF 日志吞掉。
    """
    text = line.lstrip()
    # 强前缀格式直接按类型解析，不走后续特征匹配
    if text.startswith("CEF:"):
        return parse_cef(text)
    if text.startswith("LEEF:"):
        return parse_leef(text)
    for parser in (parse_ids, parse_auditd, parse_firewall):
        parsed = parser(line)
        if parsed:
            return parsed
    return {}


def build_event(host: str, source_type: str, raw: str, fields: dict[str, Any] | None = None) -> LogEvent:
    """把解析结果组装成统一的 LogEvent 对象。"""
    parsed: dict[str, Any] = dict(fields or {})
    # 超长行先截断再解析：正则只在有限长度上跑，raw 保留更长前缀供人工排查。
    raw = raw or ""
    line = raw[:MAX_PARSE_CHARS]

    if source_type == "windows":
        parsed = {**parse_windows(parsed, line), **{k: v for k, v in parsed.items() if v not in (None, "")}}
    elif source_type in ("nginx", "apache"):
        text_parsed = parse_access_log(line) or (
            parse_nginx_error(line) if source_type == "nginx" else parse_apache_error(line)
        ) or parse_syslog(line)
        parsed = {**text_parsed, **{k: v for k, v in parsed.items() if v not in (None, "")}}
    elif source_type == "ssh":
        parsed = {**parse_ssh(line), **{k: v for k, v in parsed.items() if v not in (None, "")}}
    elif source_type == "linux":
        parsed = {**parse_ssh(line), **{k: v for k, v in parsed.items() if v not in (None, "")}}
    elif source_type in ("firewall", "ids", "waf", "vpn", "cef", "leef"):
        # 安全设备日志：先按设备格式解析，失败再退回通用 syslog
        device_parsed = parse_security_device(line) or parse_syslog(line)
        parsed = {**device_parsed, **{k: v for k, v in parsed.items() if v not in (None, "")}}
    else:  # syslog / unknown 走通用解析
        text_parsed = parse_access_log(line) or parse_security_device(line) or parse_syslog(line)
        parsed = {**text_parsed, **{k: v for k, v in parsed.items() if v not in (None, "")}}

    parsed.setdefault("timestamp", datetime.now(timezone.utc))
    parsed["host"] = parsed.get("host") or host
    parsed["source_type"] = source_type
    parsed["raw"] = raw[:MAX_RAW_CHARS]

    # 过滤掉不属于 LogEvent 的额外字段，避免校验报错
    allowed = set(LogEvent.model_fields.keys())
    clean = {k: v for k, v in parsed.items() if k in allowed}
    clean["tags"] = sorted(set(clean.get("tags") or []))
    clean["level"] = normalize_level(clean.get("level"))
    return LogEvent(**clean)


# 内容特征 -> 日志类型，按优先级从上到下匹配
# 安全设备格式放在前面：CEF/LEEF/IDS 的结构特征很强，避免被后面的通用 syslog 规则先吃掉
SOURCE_SIGNATURES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"^CEF:\d+\|"), "cef"),
    (re.compile(r"^LEEF:[\d.]+\|"), "leef"),
    (re.compile(r"\[\*\*\] \[\d+:\d+:\d+\]"), "ids"),
    (re.compile(r"\[UFW (?:BLOCK|ALLOW|LIMIT)\]|\bSRC=\d+\.\d+\.\d+\.\d+\s+DST=|filterlog:"), "firewall"),
    (re.compile(r"sshd\[\d+\]|Failed password for|Accepted (?:password|publickey) for|Invalid user "), "ssh"),
    (re.compile(r"sudo:|pam_unix\(|type=(?:SYSCALL|USER_AUTH|USER_LOGIN)\s+msg=audit"), "linux"),
    (re.compile(r'"(?:GET|POST|HEAD|PUT|DELETE|OPTIONS) \S* ?HTTP/1\.[01]"'), "nginx"),
    (re.compile(r"\[Security\]|EventID=\d+|EventRecordID|windows_event_log", re.IGNORECASE), "windows"),
    (re.compile(r"\[(?:error|warn|crit|notice)\]|, client: \d+\.\d+\.\d+\.\d+"), "nginx"),
    (re.compile(r"^\w{3}\s+\d{1,2} \d{2}:\d{2}:\d{2} \S+ [\w\-/\.]+", re.MULTILINE), "syslog"),
]


def guess_source_type(filename: str, text: str) -> str:
    """根据文件名与内容特征自动识别日志类型，无法识别时返回 unknown。

    优先使用文件名中的明确关键字（可区分 Nginx/Apache 这类解析方式相同的日志），
    其次使用内容特征，最后用文件名兜底，避免误判。
    """
    name = (filename or "").lower()
    if "nginx" in name:
        return "nginx"
    if "apache" in name or "httpd" in name:
        return "apache"
    if name.endswith(".evtx") or "windows" in name:
        return "windows"
    # 安全设备的文件名约定（如 fw.log / ids.log / waf.log / cef.log）
    for keyword, source_type in (
        ("firewall", "firewall"), ("ufw", "firewall"), ("iptables", "firewall"),
        ("pfsense", "firewall"), ("fortigate", "firewall"), ("fortinet", "firewall"),
        ("snort", "ids"), ("suricata", "ids"), ("ids", "ids"),
        ("waf", "waf"), ("vpn", "vpn"), ("cef", "cef"), ("leef", "leef"),
        ("audit", "linux"),
    ):
        if keyword in name:
            return source_type
    # "fw.log" / "fw01.log" 这类缩写：按词边界匹配，避免误伤含 fw 的其他文件名
    if re.search(r"(?:^|[^a-z])fw\d*(?:[^a-z]|$)", name):
        return "firewall"
    # 注意：Linux 也有 security.log（PAM/audit），仅凭文件名含 security 就判成 Windows
    # 会把整份 Linux 认证日志按 Windows 格式解析。这里要求同时出现 Windows 结构特征。
    if "security" in name:
        head = (text or "")[:4096]
        if "<Event" in head or "EventID=" in head or "Microsoft-Windows" in head:
            return "windows"

    sample = (text or "")[:20000]
    for pattern, source_type in SOURCE_SIGNATURES:
        if pattern.search(sample):
            return source_type

    if "auth" in name or "secure" in name:
        return "ssh"
    if "access" in name or "error" in name:
        return "nginx"
    if "syslog" in name or "message" in name:
        return "syslog"
    return "unknown"
