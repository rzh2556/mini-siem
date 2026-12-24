"""个人 AI 配置与管理员 AI 授权测试。"""
from __future__ import annotations

import pytest

from app.engine import ai
from app.system.store import SystemStore


@pytest.fixture
def system(tmp_path):
    store = SystemStore(str(tmp_path / "system.db"))
    yield store
    store.close()


def _admin_config():
    return ai.AIConfig(
        enabled=True, provider="deepseek", base_url="http://x/v1", model="admin-model", api_key="ADMINKEY",
    )


def test_resolve_uses_personal_api_when_ready(system):
    system.create_user("alice", "AlicePass123", role="operator", must_change=False)
    system.save_user_ai_config(
        "alice", {"enabled": True, "provider": "deepseek", "base_url": "http://p/v1", "model": "personal-model", "api_key": "PERSONAL"}
    )
    config, source = ai.resolve_for_user(system, _admin_config(), "alice", "operator")
    assert source == "personal"
    assert config.api_key == "PERSONAL" and config.effective_model == "personal-model"


def test_resolve_requires_admin_flag_for_admin_api(system):
    system.create_user("bob", "BobPass123", role="operator", must_change=False)
    with pytest.raises(ai.AIError):
        ai.resolve_for_user(system, _admin_config(), "bob", "operator")
    # 管理员在用户管理中授权
    system.update_user("bob", admin_ai=True)
    config, source = ai.resolve_for_user(system, _admin_config(), "bob", "operator")
    assert source == "admin" and config.api_key == "ADMINKEY"
    # 撤销授权
    system.update_user("bob", admin_ai=False)
    with pytest.raises(ai.AIError):
        ai.resolve_for_user(system, _admin_config(), "bob", "operator")


def test_admin_always_can_use_admin_api(system):
    system.ensure_admin("admin", "AdminPass123", must_change=False)
    config, source = ai.resolve_for_user(system, _admin_config(), "admin", "admin")
    assert source == "admin"


def test_viewer_can_configure_personal_api(system):
    system.create_user("viewer1", "ViewerPass123", role="viewer", must_change=False)
    assert ai.get_user_config(system, "viewer1").enabled is False
    system.save_user_ai_config(
        "viewer1", {"enabled": True, "provider": "deepseek", "base_url": "http://v/v1", "model": "m", "api_key": "K"}
    )
    config, source = ai.resolve_for_user(system, _admin_config(), "viewer1", "viewer")
    assert source == "personal" and config.is_ready()


def test_disabled_personal_falls_back_to_authorized_admin_api(system):
    system.create_user("carol", "CarolPass123", role="operator", admin_ai=True, must_change=False)
    system.save_user_ai_config("carol", {"enabled": False, "provider": "deepseek"})
    config, source = ai.resolve_for_user(system, _admin_config(), "carol", "operator")
    assert source == "admin"


def test_delete_user_removes_personal_config(system):
    system.create_user("dave", "DavePass123", role="operator", must_change=False)
    system.save_user_ai_config("dave", {"enabled": True, "api_key": "SECRET"})
    system.delete_user("dave")
    assert system.get_user_ai_config("dave") == {}
