"""安全设备日志解析：CEF / LEEF / IDS / 防火墙 / auditd。"""
from __future__ import annotations

from datetime import datetime, timezone

from app.normalize.parsers import (
    build_event,
    guess_source_type,
    parse_cef,
    parse_firewall,
    parse_ids,
    parse_leef,
    parse_security_device,
)

UTC = timezone.utc


# ---------------- CEF ----------------


def test_parse_cef_basic():
    """CEF 基础字段与扩展字段都正确映射。"""
    line = (
        "CEF:0|Fortinet|FortiGate|6.0|100|Intrusion detected|8|"
        "src=203.0.113.5 dst=10.0.0.9 spt=33445 dpt=443 msg=SQL injection attempt"
    )
    fields = parse_cef(line)
    assert fields["src_ip"] == "203.0.113.5"
    assert fields["dst_ip"] == "10.0.0.9"
    assert fields["src_port"] == 33445
    assert fields["dst_port"] == 443
    assert fields["message"] == "SQL injection attempt"
    # CEF 严重度 8 -> high
    assert fields["level"] == "high"


def test_parse_cef_severity_mapping():
    base = "CEF:0|V|P|1|100|event|{sev}|msg=test"
    assert parse_cef(base.format(sev="10"))["level"] == "critical"
    assert parse_cef(base.format(sev="3"))["level"] == "low"
    assert parse_cef(base.format(sev="5"))["level"] == "medium"
    assert parse_cef(base.format(sev="unknown"))["level"] == "medium"


def test_parse_cef_invalid_ip_dropped():
    """非法 IP 不会写入字段（否则 LogEvent 校验失败）。"""
    line = "CEF:0|V|P|1|100|e|5|src=not-an-ip msg=test"
    fields = parse_cef(line)
    assert "src_ip" not in fields


def test_parse_cef_non_cef_returns_empty():
    assert parse_cef("just a normal log line") == {}


def test_parse_cef_escaped_pipe():
    """扩展字段里转义的竖线要还原。"""
    line = r"CEF:0|V|P|1|100|e|5|msg=hello\|world"
    fields = parse_cef(line)
    assert "|" in fields["message"]


# ---------------- LEEF ----------------


def test_parse_leef_basic():
    # LEEF 格式：第 6 个竖线后的第一个字符是分隔符，之后所有字段用它分隔
    line = "LEEF:1.0|IBM|QRadar|1.0|12345|\tsrc=203.0.113.5\tdst=10.0.0.9\tsev=7\tmsg=Auth failure"
    fields = parse_leef(line)
    assert fields["src_ip"] == "203.0.113.5"
    assert fields["dst_ip"] == "10.0.0.9"
    assert fields["message"] == "Auth failure"
    assert fields["level"] == "high"


def test_parse_leef_non_leef():
    assert parse_leef("nope") == {}


# ---------------- IDS ----------------


def test_parse_ids_snort_priority():
    """Snort 优先级 1 映射为 critical。"""
    line = (
        "[**] [1:1000001:1] ET SCAN Suspicious inbound to mySQL [**] "
        "[Classification: Potentially Bad Traffic] [Priority: 1] {TCP} "
        "203.0.113.5:33445 -> 10.0.0.9:3306"
    )
    fields = parse_ids(line)
    assert fields["src_ip"] == "203.0.113.5"
    assert fields["dst_ip"] == "10.0.0.9"
    assert fields["dst_port"] == 3306
    assert fields["level"] == "critical"
    assert "mySQL" in fields["message"]


def test_parse_ids_priority_mapping():
    base = "[**] [1:1:1] msg [**] [Priority: {p}] {{TCP}} 1.1.1.1:1 -> 2.2.2.2:2"
    assert parse_ids(base.format(p=2))["level"] == "high"
    assert parse_ids(base.format(p=3))["level"] == "medium"
    assert parse_ids(base.format(p=4))["level"] == "low"


def test_parse_ids_sid_to_event_id():
    line = "[**] [1:1000001:1] test [**] [Priority: 2] {TCP} 1.1.1.1:1 -> 2.2.2.2:2"
    assert parse_ids(line)["event_id"] == 1000001


# ---------------- 防火墙 ----------------


def test_parse_firewall_iptables():
    line = (
        "kernel: IN=eth0 OUT= MAC=00:11 SRC=203.0.113.5 DST=10.0.0.9 LEN=60 "
        "PROTO=TCP SPT=33445 DPT=22"
    )
    fields = parse_firewall(line)
    assert fields["src_ip"] == "203.0.113.5"
    assert fields["dst_ip"] == "10.0.0.9"
    assert fields["dst_port"] == 22


def test_parse_firewall_ufw_block():
    line = "[UFW BLOCK] IN=eth0 SRC=203.0.113.5 DST=10.0.0.9 PROTO=TCP SPT=1 DPT=443"
    fields = parse_firewall(line)
    assert fields["level"] == "medium"
    assert "拦截" in fields["message"]


def test_parse_firewall_allow_is_info():
    """放行的流量等级为 info，不制造噪音。"""
    line = "[UFW ALLOW] IN=eth0 SRC=203.0.113.5 DST=10.0.0.9 PROTO=TCP SPT=1 DPT=443"
    assert parse_firewall(line)["level"] == "info"


def test_parse_firewall_non_firewall():
    assert parse_firewall("ordinary syslog line") == {}


# ---------------- auditd ----------------


def test_parse_auditd_syscall():
    line = (
        'type=SYSCALL msg=audit(1729000000.123:456): arch=c000003e syscall=59 '
        'success=yes exe="/usr/bin/sudo" comm="sudo" cmd="cat /etc/shadow"'
    )
    fields = parse_security_device(line)
    assert fields["channel"] == "SYSCALL"
    assert fields["process"] == "sudo"
    assert fields["command"] == "cat /etc/shadow"


def test_parse_auditd_user_auth():
    line = 'type=USER_AUTH msg=audit(1729000000.123:457): pid=1 uid=0 auid=1000 acct="root"'
    fields = parse_security_device(line)
    assert fields["user"] == "root"


# ---------------- 统一入口 ----------------


def test_parse_security_device_dispatch():
    """统一入口能识别各类设备格式。"""
    assert parse_security_device("CEF:0|V|P|1|1|e|5|msg=x") != {}
    assert parse_security_device("LEEF:1.0|V|P|1|1|\tmsg=x") != {}
    assert parse_security_device("[**] [1:1:1] m [**] [Priority: 2] {TCP} 1.1.1.1:1 -> 2.2.2.2:2") != {}
    assert parse_security_device("SRC=1.1.1.1 DST=2.2.2.2") != {}
    assert parse_security_device("完全不匹配的内容") == {}


# ---------------- 端到端组装 ----------------


def test_build_event_cef():
    """CEF 日志能组装成合法的 LogEvent。"""
    line = (
        "CEF:0|Fortinet|FortiGate|6.0|100|Intrusion|9|"
        "src=203.0.113.5 dst=10.0.0.9 dpt=443 msg=Attack detected"
    )
    event = build_event("fw-01", "cef", line)
    assert event.source_type == "cef"
    assert event.src_ip == "203.0.113.5"
    assert event.dst_port == 443
    assert event.level == "critical"


def test_build_event_ids():
    line = (
        "[**] [1:1:1] ET SCAN [**] [Classification: Scan] [Priority: 2] {TCP} "
        "203.0.113.5:1000 -> 10.0.0.9:22"
    )
    event = build_event("ids-01", "ids", line)
    assert event.source_type == "ids"
    assert event.src_ip == "203.0.113.5"
    assert event.channel == "Scan"


def test_build_event_firewall():
    line = "kernel: SRC=203.0.113.5 DST=10.0.0.9 PROTO=TCP DPT=22"
    event = build_event("fw-01", "firewall", line)
    assert event.source_type == "firewall"
    assert event.dst_port == 22


def test_build_event_unknown_auto_detects_cef():
    """source_type 为 unknown 时也能自动识别设备格式。"""
    line = "CEF:0|V|P|1|100|e|5|src=203.0.113.5 msg=test"
    event = build_event("h", "unknown", line)
    assert event.src_ip == "203.0.113.5"


# ---------------- 类型识别 ----------------


def test_guess_source_type_cef():
    assert guess_source_type("app.log", "CEF:0|V|P|1|1|e|5|msg=x") == "cef"


def test_guess_source_type_leef():
    assert guess_source_type("app.log", "LEEF:1.0|V|P|1|1|\tmsg=x") == "leef"


def test_guess_source_type_ids():
    text = "[**] [1:1:1] msg [**] [Priority: 1] {TCP} 1.1.1.1:1 -> 2.2.2.2:2"
    assert guess_source_type("snort.log", text) == "ids"


def test_guess_source_type_firewall():
    assert guess_source_type("syslog", "[UFW BLOCK] SRC=1.1.1.1 DST=2.2.2.2") == "firewall"
    assert guess_source_type("fw.log", "anything") == "firewall"


def test_guess_source_type_by_filename():
    assert guess_source_type("suricata.log", "") == "ids"
    assert guess_source_type("waf.log", "") == "waf"
    assert guess_source_type("audit.log", "") == "linux"


def test_guess_source_type_existing_types_still_work():
    """新增类型不破坏原有识别。"""
    assert guess_source_type("access.log", "") == "nginx"
    assert guess_source_type("", "sshd[123]: Failed password for root") == "ssh"
    assert guess_source_type("", "CEF:0|V|P|1|1|e|5|msg=x") == "cef"