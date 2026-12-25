"""日志归一化解析器：把 Nginx/Apache/SSH/Windows/Syslog 等原始日志解析为统一的 LogEvent。"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import unquote, urlsplit

from app.config import settings
from app.models.constants import (
    LEVEL_BY_DEVICE_SEVERITY,
    LEVEL_NUM_MAP,
    NGINX_LEVEL_MAP,
    WINDOWS_LEVEL_MAP,
)
from app.models.schemas import LogEvent
from app.utils.net import extract_ips, is_valid_ip
from app.utils.time import resolve_local_tz
from app.utils.helpers import safe_ip, merge_parsed, coerce_ports


# 无时区信息的日志时间按该时区解释（配置项 LOCAL_TIMEZONE，默认 Asia/Shanghai）。
# 之前直接按 UTC 打标、又按上海时区判断时段，会把非工作时间登录规则整体反转。
LOCAL_TZ = resolve_local_tz(settings.local_timezone, "Asia/Shanghai")

# 单条日志参与正则解析的最大字符数。正常日志远小于此值；超过说明是异常/恶意超长行，
# 截断后再解析可以避免个别正则（如 PAM 失败行）在超长输入上退化成 O(n²) 拖垮摄入。
MAX_PARSE_CHARS = 8192
# raw 字段入库上限：既保留足够上下文，又避免单条日志撑爆数据库/索引。
MAX_RAW_CHARS = 16384


ACCESS_RE = re.compile(
    r'^(?P<src_ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] '
    r'"(?P<method>[A-Za-z]+) (?P<request>[^"]*?)(?: (?P<proto>HTTP/[\d.]+))?" '
    r'(?P<status>\d{3}) (?P<size>\S+)'
    r'(?: "(?P<referer>[^"]*)" "(?P<ua>[^"]*)")?'
)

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

APACHE_ERROR_RE = re.compile(
    r"^\[(?P<ts>\w{3} \w{3} \d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)? \d{4})\] "
    r"\[(?P<module>[\w:]+)\] \[pid (?P<pid>\d+)\](?: \[client (?P<src_ip>[^\]:]+)(?::\d+)?\])? (?P<message>.*)$"
)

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

SYSLOG_RFC3164_RE = re.compile(
    r"^(?P<ts>\w{3}\s+\d{1,2} \d{2}:\d{2}:\d{2}) (?P<host>\S+) (?P<process>[\w\-/\.]+)(?:\[(?P<pid>\d+)\])?: ?(?P<message>.*)$"
)
SYSLOG_RFC5424_RE = re.compile(
    r"^<(?P<pri>\d+)>(?P<ver>\d) (?P<ts>\S+) (?P<host>\S+) (?P<app>\S+) (?P<procid>\S+) (?P<msgid>\S+) ?(?:- |(?P<structured>\[.*?\]))?(?P<message>.*)$"
)

def parse_ts(value: str) -> datetime:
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
    if value is None or value == "-":
        return None
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def normalize_level(value: Any) -> str:
    """把各种来源的等级统一成 critical/error/warning/info（兼容 Windows Level、syslog 数字与文本等级）。"""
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
    fields["src_ip"] = safe_ip(fields["src_ip"])
    return fields


_HTTP_METHOD_RE = re.compile(r"^[A-Z]{3,8}$")


def _split_request_line(text: str) -> tuple[str | None, dict[str, str | None]]:
    """把完整请求行拆成 (method, split_request(path))；仅用于 error.log 这类带方法的场景。"""
    parts = text.split(" ")
    if len(parts) >= 2 and _HTTP_METHOD_RE.match(parts[0]):
        return parts[0], split_request(parts[1])
    return None, split_request(text)


def parse_nginx_error(line: str) -> dict[str, Any]:
    match = NGINX_ERROR_RE.match(line)
    if not match:
        return {}
    data = match.groupdict()
    message = data.get("message") or ""
    client = NGINX_CLIENT_RE.search(message)
    request = NGINX_REQUEST_RE.search(message)
    method, req = _split_request_line(request.group("request") if request else "")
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


SSH_HEADER_RE = re.compile(
    r"^(?P<ts>\w{3}\s+\d{1,2} \d{2}:\d{2}:\d{2}) (?P<host>\S+) "
    r"(?P<proc>[\w\-/\.]+)(?:\[(?P<pid>\d+)\])?: ?(?P<body>.*)$"
)


def _ssh_header(line: str) -> tuple[datetime, str | None, str, str]:
    match = SSH_HEADER_RE.match(line)
    if not match:
        return datetime.now(timezone.utc), None, "sshd", line
    return (
        parse_ts(match.group("ts")),
        match.group("host"),
        match.group("proc"),
        match.group("body"),
    )




def _ssh_failed(body: str) -> dict[str, Any]:
    match = SSH_FAILED_RE.search(body)
    if not match:
        return {}
    return {
        "src_ip": match.group("src_ip"),
        "user": match.group("user"),
        "src_port": safe_int(match.group("port")),
        "level": "warning",
        "tags": ["auth.failed"],
    }


def _ssh_accepted(body: str) -> dict[str, Any]:
    match = SSH_ACCEPTED_RE.search(body)
    if not match:
        return {}
    return {
        "src_ip": match.group("src_ip"),
        "user": match.group("user"),
        "src_port": safe_int(match.group("port")),
        "tags": ["auth.success"],
    }


def _ssh_invalid_user(body: str) -> dict[str, Any]:
    match = SSH_INVALID_USER_RE.search(body)
    if not match:
        return {}
    return {
        "src_ip": match.group("src_ip"),
        "user": match.group("user"),
        "src_port": safe_int(match.group("port")),
        "level": "warning",
        "tags": ["auth.invalid_user"],
    }


def _ssh_sudo(body: str) -> dict[str, Any]:
    match = SUDO_RE.search(body)
    if not match:
        return {}
    return {
        "user": match.group("user"),
        "command": match.group("command"),
        "tags": ["sudo"],
        "level": "warning" if "authentication failure" in body.lower() else "info",
    }


def _ssh_pam_failure(body: str) -> dict[str, Any]:
    if not SSH_PAM_FAIL_RE.search(body):
        return {}
    fields: dict[str, Any] = {"level": "warning", "tags": ["auth.failed"]}
    rhost = SSH_PAM_RHOST_RE.search(body)
    pam_user = SSH_PAM_USER_RE.search(body)
    # rhost= 后面可能为空（本地登录），此时不写入 src_ip，交给后续 IP 校验兜底
    if rhost:
        fields["src_ip"] = rhost.group(1)
    if pam_user:
        fields["user"] = pam_user.group(1)
    return fields


def _ssh_disconnect(body: str) -> dict[str, Any]:
    match = SSH_DISCONNECT_RE.search(body)
    if not match:
        return {}
    return {
        "src_ip": match.group("src_ip"),
        "src_port": safe_int(match.group("port")),
        "user": match.group("user"),
    }


SSH_EVENT_HANDLERS = (
    _ssh_failed,
    _ssh_accepted,
    _ssh_invalid_user,
    _ssh_sudo,
    _ssh_pam_failure,
    _ssh_disconnect,
)


def parse_ssh(line: str) -> dict[str, Any]:
    ts, host, process, body = _ssh_header(line)
    result: dict[str, Any] = {
        "timestamp": ts,
        "process": process,
        "message": body,
        "level": "info",
    }

    for handler in SSH_EVENT_HANDLERS:
        fields = handler(body)
        if fields:
            result.update(fields)
            break

    if result.get("src_ip"):
        result["src_ip"] = safe_ip(result["src_ip"])
    if result.get("host") is None and host:
        result["host"] = host
    return result


def parse_syslog(line: str) -> dict[str, Any]:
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

def parse_cef(line: str) -> dict[str, Any]:
    match = CEF_RE.match(line.strip())
    if not match:
        return {}
    extension = match.group("extension") or ""
    ext: dict[str, str] = {}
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
    coerce_ports(fields, "src_port", "dst_port")
    if fields.get("src_ip") and not is_valid_ip(str(fields["src_ip"])):
        fields.pop("src_ip", None)
    if fields.get("dst_ip") and not is_valid_ip(str(fields["dst_ip"])):
        fields.pop("dst_ip", None)
    return fields


def parse_leef(line: str) -> dict[str, Any]:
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
    coerce_ports(fields, "src_port", "dst_port")
    if fields.get("src_ip") and not is_valid_ip(str(fields["src_ip"])):
        fields.pop("src_ip", None)
    return fields


def parse_ids(line: str) -> dict[str, Any]:
    """解析 Snort/Suricata fast 日志（优先级 1 最严重映射为 critical）。"""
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
        sid = match.group("sid").split(":")[1] if ":" in match.group("sid") else match.group("sid")
        if sid.isdigit():
            fields["event_id"] = int(sid)
    if match.group("classification"):
        fields["channel"] = match.group("classification").strip()
    return fields


def parse_firewall(line: str) -> dict[str, Any]:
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
                fields[port_key] = value
        coerce_ports(fields, "src_port", "dst_port")
        if iptables_match.group("proto"):
            fields["channel"] = iptables_match.group("proto")
    if "[UFW " in line and "message" not in fields:
        ufw_match = FW_UFW_RE.search(line)
        if ufw_match:
            fields["message"] = f"UFW {ufw_match.group('action')}"
            fields["level"] = "medium"
    return fields


def parse_auditd(line: str) -> dict[str, Any]:
    match = AUDITD_RE.search(line)
    if not match:
        return {}
    fields: dict[str, Any] = {
        "message": f"auditd {match.group('type')}",
        "channel": match.group("type"),
        "level": "info",
    }
    comm = re.search(r'\bcomm="?([^"\s]+)"?', line)
    if comm:
        fields["process"] = comm.group(1)
    cmd = re.search(r'\bcmd="?([^"]+)"?', line)
    if cmd:
        fields["command"] = cmd.group(1).strip()
    exe = re.search(r'\bexe="?([^"\s]+)"?', line)
    if exe and "process" not in fields:
        fields["process"] = exe.group(1).rsplit("/", 1)[-1]
    acct = re.search(r'\bacct="?([^"\s]+)"?', line)
    if acct:
        fields["user"] = acct.group(1)
    if match.group("type") in ("USER_AUTH", "USER_LOGIN", "USER_ACCT"):
        fields["level"] = "low"
    if fields.get("command") or fields.get("process") in ("sudo", "su"):
        fields["level"] = "medium"
    return fields


def parse_security_device(line: str) -> dict[str, Any]:
    """安全设备日志统一入口：按格式特征依次尝试 CEF/LEEF/IDS/防火墙/auditd（CEF/LEEF 前缀最强须先判）。"""
    text = line.lstrip()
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
    parsed: dict[str, Any] = dict(fields or {})
    raw = raw or ""
    line = raw[:MAX_PARSE_CHARS]

    if source_type == "windows":
        parsed = merge_parsed(parse_windows(parsed, line), parsed)
    elif source_type in ("nginx", "apache"):
        text_parsed = parse_access_log(line) or (
            parse_nginx_error(line) if source_type == "nginx" else parse_apache_error(line)
        ) or parse_syslog(line)
        parsed = merge_parsed(text_parsed, parsed)
    elif source_type == "ssh":
        parsed = merge_parsed(parse_ssh(line), parsed)
    elif source_type == "linux":
        parsed = merge_parsed(parse_ssh(line), parsed)
    elif source_type in ("firewall", "ids", "waf", "vpn", "cef", "leef"):
        device_parsed = parse_security_device(line) or parse_syslog(line)
        parsed = merge_parsed(device_parsed, parsed)
    else:  # syslog / unknown 走通用解析
        text_parsed = parse_access_log(line) or parse_security_device(line) or parse_syslog(line)
        parsed = merge_parsed(text_parsed, parsed)

    parsed.setdefault("timestamp", datetime.now(timezone.utc))
    parsed["host"] = parsed.get("host") or host
    parsed["source_type"] = source_type
    parsed["raw"] = raw[:MAX_RAW_CHARS]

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
    """根据文件名与内容特征自动识别日志类型：文件名明确关键字优先，其次内容特征，最后文件名兜底。"""
    name = (filename or "").lower()
    if "nginx" in name:
        return "nginx"
    if "apache" in name or "httpd" in name:
        return "apache"
    if name.endswith(".evtx") or "windows" in name:
        return "windows"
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
