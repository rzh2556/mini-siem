"""C/S 拆分后的防火墙编排测试：服务端只下发指令，Agent 回报后才记录。"""
from __future__ import annotations

import asyncio

import pytest

from app.engine.firewall import FirewallError, FirewallManager
from app.system.store import SystemStore


@pytest.fixture
def system(tmp_path):
    store = SystemStore(str(tmp_path / "system.db"))
    yield store
    store.close()


@pytest.fixture
def manager(system):
    mgr = FirewallManager(system)
    # 测试默认走真实下发指令（关闭演练只记录）
    mgr.save_config({"dry_run": False})
    return mgr


def _register(system, agent_id="agent-1", hostname="web-01", firewalls=("nftables",)):
    system.register_agent(
        agent_id,
        hostname,
        version="1.0",
        platform="linux",
        capabilities=["firewall_ban"],
        firewalls=list(firewalls),
        privileged=True,
    )


def test_server_firewall_module_has_no_command_execution():
    """服务端 firewall.py 不得包含任何本机防火墙命令执行。"""
    import inspect

    from app.engine import firewall

    source = inspect.getsource(firewall)
    assert "subprocess" not in source
    assert "import shutil" not in source
    # 不能再有本机 provider 实现
    assert not hasattr(firewall, "NftProvider")
    assert not hasattr(firewall, "IptablesProvider")


def test_request_ban_requires_registered_agent(system, manager):
    with pytest.raises(FirewallError) as exc:
        asyncio.run(manager.request_ban("web-01", "8.8.8.8"))
    assert "Agent" in str(exc.value)


def test_ban_enqueues_command_and_waits_for_agent_report(system, manager):
    _register(system)
    result = asyncio.run(manager.request_ban("web-01", "8.8.8.8", seconds=600, operator="alice"))
    assert result["mode"] == "agent"
    assert result["status"] == "queued"
    cmd_id = result["command_id"]
    assert cmd_id
    # 还没执行：不能有生效封禁记录
    assert system.active_firewall_bans() == []
    # Agent 拉取到这条指令
    commands = system.pending_agent_commands("agent-1")
    assert any(c["id"] == cmd_id for c in commands)
    assert commands[0]["status"] == "delivered"
    # Agent 回报成功
    record = system.finish_agent_command(
        cmd_id, "agent-1", "done", {"ok": True, "provider": "nftables", "ip": "8.8.8.8"}
    )
    asyncio.run(manager.record_agent_result(record))
    bans = system.active_firewall_bans(hostname="web-01")
    assert len(bans) == 1
    assert bans[0]["ip"] == "8.8.8.8"
    assert bans[0]["provider"] == "nftables"
    assert bans[0]["agent_id"] == "agent-1"
    assert bans[0]["operator"] == "alice"


def test_agent_failure_does_not_create_active_ban(system, manager):
    _register(system)
    result = asyncio.run(manager.request_ban("web-01", "8.8.8.8"))
    record = system.finish_agent_command(
        result["command_id"], "agent-1", "failed", {"ok": False, "error": "permission denied"}
    )
    asyncio.run(manager.record_agent_result(record))
    assert system.active_firewall_bans() == []


def test_unban_enqueues_and_closes_after_agent_report(system, manager):
    _register(system)
    ban = asyncio.run(manager.request_ban("web-01", "8.8.8.8"))
    record = system.finish_agent_command(ban["command_id"], "agent-1", "done", {"ok": True})
    asyncio.run(manager.record_agent_result(record))
    assert len(system.active_firewall_bans()) == 1
    unban = asyncio.run(manager.request_unban("web-01", "8.8.8.8", operator="bob"))
    assert unban["status"] == "queued"
    record = system.finish_agent_command(unban["command_id"], "agent-1", "done", {"ok": True})
    asyncio.run(manager.record_agent_result(record))
    assert system.active_firewall_bans() == []


def test_internal_ip_rejected(manager):
    with pytest.raises(FirewallError):
        asyncio.run(manager.request_ban("web-01", "10.0.0.5"))
    with pytest.raises(FirewallError):
        asyncio.run(manager.request_ban("web-01", "not-an-ip"))


def test_agent_offline_rejected(system, manager):
    _register(system)
    system._conn.execute("UPDATE agents SET last_seen = ? WHERE agent_id = 'agent-1'", ("2000-01-01T00:00:00+00:00",))
    system._conn.commit()
    with pytest.raises(FirewallError) as exc:
        asyncio.run(manager.request_ban("web-01", "8.8.8.8"))
    assert "离线" in str(exc.value)


def test_agent_without_firewall_rejected(system, manager):
    _register(system, firewalls=())
    with pytest.raises(FirewallError) as exc:
        asyncio.run(manager.request_ban("web-01", "8.8.8.8"))
    assert "防火墙" in str(exc.value)


def test_ban_records_are_per_host(system, manager):
    """同一 IP 在不同主机上是两条独立封禁记录。"""
    _register(system, "agent-1", "web-01")
    _register(system, "agent-2", "web-02")
    for host, agent in (("web-01", "agent-1"), ("web-02", "agent-2")):
        r = asyncio.run(manager.request_ban(host, "8.8.8.8"))
        rec = system.finish_agent_command(r["command_id"], agent, "done", {"ok": True, "provider": "nftables"})
        asyncio.run(manager.record_agent_result(rec))
    assert len(system.active_firewall_bans()) == 2
    assert len(system.active_firewall_bans(hostname="web-01")) == 1


def test_auto_ban_on_alert_routes_to_host_agent(system, manager):
    manager.save_config({"enabled": True, "dry_run": False, "min_severity": "high"})
    _register(system, "agent-1", "web-01")
    result = asyncio.run(
        manager.auto_ban_on_alert({"id": "a1", "host": "web-01", "src_ip": "8.8.8.8", "severity": "high"}, "r1", "暴力破解")
    )
    assert result is not None and result["status"] == "queued"
    commands = system.pending_agent_commands("agent-1")
    assert commands and commands[0]["action"] == "firewall_ban"
    assert commands[0]["params"]["ip"] == "8.8.8.8"


def test_sweep_enqueues_expiry_unban(system, manager):
    _register(system)
    r = asyncio.run(manager.request_ban("web-01", "8.8.8.8", seconds=60))
    record = system.finish_agent_command(r["command_id"], "agent-1", "done", {"ok": True})
    asyncio.run(manager.record_agent_result(record))
    # 把它改成已过期
    system._conn.execute("UPDATE firewall_bans SET expires_at = ? WHERE ip = '8.8.8.8'", ("2000-01-01T00:00:00+00:00",))
    system._conn.commit()
    asyncio.run(manager.sweep())
    commands = system.pending_agent_commands("agent-1")
    assert any(c["action"] == "firewall_unban" and c["params"]["ip"] == "8.8.8.8" for c in commands)


def test_provider_selected_forwarded_to_agent(system, manager):
    """管理员在防火墙配置里选了防火墙实现后，封禁/解封指令的 params 带上该实现。"""
    _register(system)
    config = manager.save_config({"provider": "iptables"})
    assert config["provider"] == "iptables"
    asyncio.run(manager.request_ban("web-01", "8.8.8.8"))
    commands = system.pending_agent_commands("agent-1")
    assert commands[0]["params"].get("provider") == "iptables"
    asyncio.run(manager.request_unban("web-01", "8.8.8.8"))
    commands = system.pending_agent_commands("agent-1")
    assert any(c["action"] == "firewall_unban" and c["params"].get("provider") == "iptables" for c in commands)


def test_provider_auto_means_no_provider_param(system, manager):
    _register(system)
    manager.save_config({"provider": "auto"})
    asyncio.run(manager.request_ban("web-01", "8.8.8.8"))
    commands = system.pending_agent_commands("agent-1")
    assert "provider" not in commands[0]["params"]


def test_provider_invalid_rejected(manager):
    with pytest.raises(FirewallError):
        manager.save_config({"provider": "nope"})


def test_host_provider_overrides_global_provider(system, manager):
    """主机负责人单独选择的防火墙实现覆盖管理员全局默认，且持久化可读。"""
    _register(system)
    manager.save_config({"provider": "auto"})
    assert system.get_host_firewall_provider("web-01") is None
    system.set_host_firewall_provider("web-01", "iptables", updated_by="op1")
    assert system.get_host_firewall_provider("web-01") == "iptables"
    assert system.host_firewall_providers() == {"web-01": "iptables"}
    asyncio.run(manager.request_ban("web-01", "8.8.8.8"))
    commands = system.pending_agent_commands("agent-1")
    assert commands[0]["params"].get("provider") == "iptables"
    # 状态里也带上每台主机的选择
    status = asyncio.run(manager.status())
    assert status["agents"][0]["host_provider"] == "iptables"
    assert manager.provider_param("web-01") == {"provider": "iptables"}
    # 未单独配置的主机走全局默认
    _register(system, "agent-2", "db-01")
    assert manager.provider_param("db-01") == {}


def test_agent_execute_respects_provider_choice():
    import sys
    from pathlib import Path

    agent_dir = Path(__file__).resolve().parents[2] / "agent"
    if str(agent_dir) not in sys.path:
        sys.path.insert(0, str(agent_dir))
    import agent_control

    ok, result = agent_control.execute_command(
        {"action": "firewall_ban", "params": {"ip": "8.8.8.8", "provider": "nope"}}, None
    )
    assert not ok and "不支持" in result["error"]
