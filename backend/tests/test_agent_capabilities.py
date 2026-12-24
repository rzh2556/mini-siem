"""Agent 扩展能力与远程配置测试：outbox 缓存、资产采集、远程配置合并、自升级校验、服务端配置下发。"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

AGENT_DIR = Path(__file__).resolve().parents[2] / "agent"
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))


def test_collect_assets_has_expected_shape():
    import agent_extras

    assets = agent_extras.collect_assets()
    assert assets["hostname"]
    assert isinstance(assets["ips"], list)
    assert isinstance(assets["ports"], list)
    assert "os" in assets and "kernel" in assets and "mac" in assets


def test_outbox_caches_on_failure_and_flushes():
    import agent_extras

    class Flaky:
        def __init__(self):
            self.fail = True
            self.sent = []

        def send(self, source_type, events):
            if self.fail:
                raise RuntimeError("network down")
            self.sent.append((source_type, len(events)))
            return len(events)

    class Reporter:
        batch_size = 10

        def send(self, source_type, events):
            if reporter.fail:
                raise RuntimeError("down")
            reporter.sent.append((source_type, len(events)))
            return len(events)

    reporter = Reporter()
    reporter.fail = True
    reporter.sent = []
    tmp = Path(__file__).resolve().parent
    import tempfile

    box = agent_extras.Outbox(Path(tempfile.mkdtemp()))
    assert box.append("ssh", [{"raw": "a"}, {"raw": "b"}]) == 1
    assert box.append("nginx", [{"raw": "c"}]) == 2
    # 补传失败：缓存保留
    assert box.flush(reporter) == 0
    assert box.count() == 2
    # 恢复后补传成功并清空
    reporter.fail = False
    assert box.flush(reporter) == 3
    assert box.count() == 0
    assert reporter.sent == [("ssh", 2), ("nginx", 1)]


def test_apply_remote_config_merges():
    import agent_extras

    base = {
        "server": {"interval": 5},
        "sources": [{"name": "a", "enabled": True}, {"name": "b", "enabled": True}],
    }
    merged = agent_extras.apply_remote_config(base, {"interval": 10, "sources": ["b"]})
    assert merged["server"]["interval"] == 10
    assert {s["name"]: s["enabled"] for s in merged["sources"]} == {"a": False, "b": True}
    # 空远程配置：原样返回
    assert agent_extras.apply_remote_config(base, {}) is base


def test_perform_upgrade_verifies_sha256(tmp_path):
    import agent_extras

    payload = b"#!/usr/bin/env python3\n\ndef main():\n    return 0\n"
    src = tmp_path / "new.py"
    src.write_bytes(payload)
    digest = __import__("hashlib").sha256(payload).hexdigest()
    target = tmp_path / "siem_agent.py"
    target.write_text("old", encoding="utf-8")

    # 校验和不匹配时拒绝替换
    ok, msg = agent_extras.perform_upgrade(src.as_uri(), "deadbeef", "2.1.0", target_file=target)
    assert not ok and "校验失败" in msg
    assert target.read_text(encoding="utf-8") == "old"
    # 校验成功：替换文件
    ok, msg = agent_extras.perform_upgrade(src.as_uri(), digest, "2.1.0", target_file=target)
    assert ok and "2.1.0" in msg
    assert target.read_bytes() == payload
    assert (tmp_path / "version").read_text(encoding="utf-8") == "2.1.0"


def test_agent_config_store(tmp_path):
    from app.system.store import SystemStore

    system = SystemStore(str(tmp_path / "system.db"))
    try:
        system.register_agent("ag1", "web-01", version="2.0.0", firewalls=["nftables"])
        agent = system.set_agent_config("ag1", {"interval": 10, "sources": ["a"]})
        assert agent["config_version"] == 1
        assert agent["config"]["interval"] == 10
        # 心跳再次注册不会覆盖已有 config
        system.register_agent("ag1", "web-01", assets={"ips": ["10.0.0.5"]})
        agent = system.get_agent("ag1")
        assert agent["config"]["sources"] == ["a"]
        assert agent["assets"]["ips"] == ["10.0.0.5"]
        cleared = system.clear_agent_config("ag1")
        assert cleared["config_version"] == 2 and cleared["config"] == {}
    finally:
        system.close()
