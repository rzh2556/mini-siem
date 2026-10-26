"""app/normalize/parsers.py：各日志源 -> LogEvent 的字段解析。"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.normalize.parsers import (
    build_event,
    guess_source_type,
    parse_ts,
    parse_windows_xml,
)

NGINX_LINE = (
    '203.0.113.7 - alice [10/Oct/2024:13:55:36 +0800] '
    '"GET /index.html?q=1 HTTP/1.1" 200 612 "http://example.test/ref" '
    '"Mozilla/5.0 (X11)"'
)
APACHE_LINE = (
    '198.51.100.5 - - [10/Oct/2024:13:55:36 +0800] '
    '"POST /login HTTP/1.0" 404 33'
)
SSH_FAILED_LINE = (
    "Oct 10 13:55:36 host1 sshd[1234]: Failed password for invalid user bob "
    "from 198.51.100.9 port 4022 ssh2"
)
SSH_ACCEPTED_LINE = (
    "Oct 10 13:55:40 host1 sshd[1235]: Accepted publickey for deploy "
    "from 203.0.113.9 port 50022 ssh2: RSA SHA256:abc"
)
SYSLOG_RFC3164_LINE = (
    "Oct 10 13:55:36 myhost sshd[1234]: Failed password for root "
    "from 198.51.100.9 port 22 ssh2"
)
SYSLOG_RFC5424_LINE = "<11>1 2024-10-10T05:55:36Z host1 app 123 ID47 - failed login"
WINDOWS_4625_XML = (
    '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
    "<System><EventID>4625</EventID><Level>2</Level>"
    "<Channel>Security</Channel><Computer>WIN-DC01</Computer>"
    '<TimeCreated SystemTime="2024-10-10T05:55:36.1234567Z"/></System>'
    "<EventData>"
    '<Data Name="TargetUserName">administrator</Data>'
    '<Data Name="IpAddress">198.51.100.44</Data>'
    '<Data Name="LogonType">3</Data>'
    "</EventData></Event>"
)
WINDOWS_4625_XML_NO_LEVEL = (
    '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
    "<System><EventID>4625</EventID><Channel>Security</Channel>"
    "<Computer>WIN-DC01</Computer></System><EventData>"
    '<Data Name="TargetUserName">administrator</Data>'
    '<Data Name="IpAddress">198.51.100.44</Data>'
    "</EventData></Event>"
)


# ---------------------------------------------------------------- access log
def test_nginx_access_combined_fields():
    event = build_event("web01", "nginx", NGINX_LINE)

    assert event.source_type == "nginx"
    assert event.host == "web01"
    assert event.src_ip == "203.0.113.7"
    assert event.user == "alice"
    assert event.method == "GET"
    assert event.url == "/index.html?q=1"
    assert event.path == "/index.html"
    assert event.status_code == 200
    assert event.user_agent == "Mozilla/5.0 (X11)"
    assert event.level == "info"
    assert event.message == NGINX_LINE
    assert event.raw == NGINX_LINE
    assert event.timestamp == datetime(2024, 10, 10, 5, 55, 36, tzinfo=timezone.utc)


def test_apache_access_simple_4xx_is_warning():
    event = build_event("web02", "apache", APACHE_LINE)

    assert event.source_type == "apache"
    assert event.src_ip == "198.51.100.5"
    assert event.user is None
    assert event.method == "POST"
    assert event.url == "/login"
    assert event.status_code == 404
    assert event.user_agent is None
    assert event.level == "warning"


def test_access_log_dash_src_ip_and_user_are_none():
    line = '203.0.113.7 - - [10/Oct/2024:13:55:36 +0800] "GET / HTTP/1.1" 500 0'
    event = build_event("web01", "nginx", line)

    assert event.user is None
    assert event.src_ip == "203.0.113.7"
    assert event.level == "error"


# ---------------------------------------------------------------- ssh
def test_ssh_failed_login():
    event = build_event("host1", "ssh", SSH_FAILED_LINE)

    assert event.source_type == "ssh"
    assert event.level == "warning"
    assert event.tags == ["auth.failed"]
    assert event.user == "bob"
    assert event.src_ip == "198.51.100.9"
    assert event.src_port == 4022
    assert event.process == "sshd"
    assert event.message == (
        "Failed password for invalid user bob from 198.51.100.9 port 4022 ssh2"
    )
    # RFC3164 风格时间没有年份，parse_ssh 会补上当前年份
    expected_year = datetime.now(timezone.utc).year
    assert event.timestamp == datetime(
        expected_year, 10, 10, 5, 55, 36, tzinfo=timezone.utc
    )


def test_ssh_accepted_login():
    event = build_event("host1", "ssh", SSH_ACCEPTED_LINE)

    assert event.tags == ["auth.success"]
    assert event.user == "deploy"
    assert event.src_ip == "203.0.113.9"
    assert event.src_port == 50022


# ---------------------------------------------------------------- syslog
def test_syslog_rfc3164_basic_fields():
    event = build_event("myhost", "syslog", SYSLOG_RFC3164_LINE)

    assert event.source_type == "syslog"
    assert event.host == "myhost"
    assert event.process == "sshd"
    assert event.message == (
        "Failed password for root from 198.51.100.9 port 22 ssh2"
    )
    # RFC3164 没有等级字段，保持 info
    assert event.level == "info"
    # 无年份时间按本机时区（Asia/Shanghai）解释后转 UTC
    assert event.timestamp.tzinfo is not None
    assert (event.timestamp.month, event.timestamp.day) == (10, 10)
    assert (event.timestamp.hour, event.timestamp.minute) == (5, 55)


def test_syslog_rfc5424_level_from_priority():
    event = build_event("host1", "syslog", SYSLOG_RFC5424_LINE)

    assert event.host == "host1"
    assert event.process == "app"
    assert event.message == "failed login"
    # <11> -> 11 % 8 == 3 -> warning
    assert event.level == "warning"
    assert event.timestamp == datetime(2024, 10, 10, 5, 55, 36, tzinfo=timezone.utc)


# ---------------------------------------------------------------- windows
def test_windows_4625_xml_extracts_fields():
    event = build_event("WIN-DC01", "windows", WINDOWS_4625_XML)

    assert event.source_type == "windows"
    assert event.host == "WIN-DC01"
    assert event.channel == "Security"
    assert event.event_id == 4625
    assert event.user == "administrator"
    assert event.src_ip == "198.51.100.44"
    # XML 里的 <Level>2</Level> 直接映射成 error
    assert event.level == "error"
    assert event.raw == WINDOWS_4625_XML


def test_windows_4625_without_level_defaults_to_warning():
    event = build_event("WIN-DC01", "windows", WINDOWS_4625_XML_NO_LEVEL)

    assert event.event_id == 4625
    assert event.user == "administrator"
    assert event.src_ip == "198.51.100.44"
    # 安全事件 ID 缺省降级为 warning，避免 4625 被当普通信息漏掉
    assert event.level == "warning"
    assert event.timestamp.tzinfo is not None


def test_windows_structured_fields_override_xml():
    fields = {
        "timestamp": "2024-10-10T05:55:36.123456Z",
        "user": "override-user",
        "src_ip": "203.0.113.99",
        "message": "structured message",
    }
    event = build_event("WIN-DC01", "windows", WINDOWS_4625_XML, fields)

    assert event.user == "override-user"
    assert event.src_ip == "203.0.113.99"
    assert event.message == "structured message"
    assert event.timestamp == datetime(
        2024, 10, 10, 5, 55, 36, 123456, tzinfo=timezone.utc
    )


def test_parse_windows_xml_ignores_non_xml():
    assert parse_windows_xml("plain text log line") == {}
    assert parse_windows_xml("") == {}


# ---------------------------------------------------------------- parse_ts
@pytest.mark.parametrize(
    "value, expected",
    [
        ("2024-10-10T05:55:36Z", datetime(2024, 10, 10, 5, 55, 36, tzinfo=timezone.utc)),
        ("2024-10-10 13:55:36", datetime(2024, 10, 10, 5, 55, 36, tzinfo=timezone.utc)),
        (
            "10/Oct/2024:13:55:36 +0800",
            datetime(2024, 10, 10, 5, 55, 36, tzinfo=timezone.utc),
        ),
    ],
)
def test_parse_ts_formats(value, expected):
    assert parse_ts(value) == expected


def test_parse_ts_invalid_falls_back_to_now():
    before = datetime.now(timezone.utc)
    parsed = parse_ts("not-a-timestamp")
    after = datetime.now(timezone.utc)

    assert before - timedelta(seconds=1) <= parsed <= after + timedelta(seconds=1)
    assert parsed.tzinfo is not None


# ---------------------------------------------------------------- guess type
@pytest.mark.parametrize(
    "filename, text, expected",
    [
        ("nginx-access.log", "", "nginx"),
        ("apache-access.log", "", "apache"),
        ("windows-security.evtx", "", "windows"),
        ("security.log", WINDOWS_4625_XML, "windows"),
        ("access.log", NGINX_LINE, "nginx"),
        ("secure.log", SSH_FAILED_LINE, "ssh"),
        ("unknown.log", "just some random text", "unknown"),
    ],
)
def test_guess_source_type(filename, text, expected):
    assert guess_source_type(filename, text) == expected
