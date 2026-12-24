"""管理员认证接口：登录、当前用户信息、修改密码。"""
from __future__ import annotations

import logging
import threading
import time
from collections import deque

from fastapi import APIRouter, Depends, HTTPException, Request

from app.api.utils import require_login
from app.models.schemas import ChangePasswordRequest, LoginRequest, LoginResponse
from app.state import state

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/auth", tags=["认证"])

# 新密码最低长度，前后端共用同一份约束，避免规则漂移
MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 128

# ---- 登录失败限流 ----
# 没有限流时，任何人都可以对 admin 账号做无限次口令爆破（每次代价仅一次 PBKDF2）。
LOGIN_WINDOW_SECONDS = 300
LOGIN_MAX_FAILURES_PER_USER = 5
LOGIN_MAX_FAILURES_PER_IP = 20
LOGIN_RETRY_AFTER_SECONDS = 300

_login_failures: dict[str, deque[float]] = {}
_login_lock = threading.Lock()


def _record_failure(bucket: str, now: float) -> None:
    """记录一次失败时间戳，并淘汰窗口外的历史记录。"""
    with _login_lock:
        stamps = _login_failures.setdefault(bucket, deque())
        while stamps and stamps[0] < now - LOGIN_WINDOW_SECONDS:
            stamps.popleft()
        stamps.append(now)


def _failure_status(bucket: str, limit: int, now: float) -> int | None:
    """返回距解锁剩余秒数；未触发限流时返回 None。"""
    with _login_lock:
        stamps = _login_failures.get(bucket)
        if not stamps:
            return None
        while stamps and stamps[0] < now - LOGIN_WINDOW_SECONDS:
            stamps.popleft()
        if len(stamps) < limit:
            return None
        return max(1, int(LOGIN_RETRY_AFTER_SECONDS - (now - stamps[0])))


def _clear_failures(*buckets: str) -> None:
    """登录成功后清空该账号与来源 IP 的失败记录。"""
    with _login_lock:
        for bucket in buckets:
            _login_failures.pop(bucket, None)


def _validate_new_password(password: str) -> None:
    """校验新密码复杂度：长度 8~128，且不能包含空白字符。"""
    if not password or len(password) < MIN_PASSWORD_LENGTH:
        raise HTTPException(status_code=400, detail=f"新密码至少 {MIN_PASSWORD_LENGTH} 位")
    if len(password) > MAX_PASSWORD_LENGTH:
        raise HTTPException(status_code=400, detail=f"新密码不能超过 {MAX_PASSWORD_LENGTH} 位")
    if any(ch.isspace() for ch in password):
        raise HTTPException(status_code=400, detail="新密码不能包含空格")


@router.post("/login", response_model=LoginResponse, summary="管理员登录")
async def login(payload: LoginRequest, request: Request) -> LoginResponse:
    """校验账号密码并签发 JWT（带失败限流）。"""
    if state.system is None:
        raise HTTPException(status_code=503, detail="系统尚未初始化完成")

    username = payload.username.strip()
    client_ip = request.client.host if request.client else "unknown"
    now = time.monotonic()

    for bucket, limit, label in (
        (f"user:{username}", LOGIN_MAX_FAILURES_PER_USER, "该账号"),
        (f"ip:{client_ip}", LOGIN_MAX_FAILURES_PER_IP, "该来源"),
    ):
        remaining = _failure_status(bucket, limit, now)
        if remaining is not None:
            logger.warning("登录失败次数过多，已临时拒绝：%s（来源 %s）", username, client_ip)
            raise HTTPException(
                status_code=429,
                detail=f"{label}登录失败次数过多，请 {remaining} 秒后重试",
                headers={"Retry-After": str(remaining)},
            )

    user = state.system.authenticate(username, payload.password)
    if not user:
        _record_failure(f"user:{username}", now)
        _record_failure(f"ip:{client_ip}", now)
        raise HTTPException(status_code=401, detail="用户名或密码错误")

    _clear_failures(f"user:{username}", f"ip:{client_ip}")
    token, expires_at = state.system.issue_token(user["username"])
    logger.info("登录成功：%s（来源 %s）", user["username"], client_ip)
    return LoginResponse(
        access_token=token,
        expires_at=expires_at,
        username=user["username"],
        must_change_password=user["must_change"],
        role=user.get("role", "operator"),
        display_name=user.get("display_name"),
    )


@router.get("/me", summary="当前登录用户")
async def me(username: str = Depends(require_login)) -> dict[str, object]:
    """返回当前登录用户名、角色与可见范围（前端用于校验令牌与菜单控制）。"""
    assert state.system is not None
    from app.api.scope import visible_hosts

    row = state.system.get_user(username) or {}
    role = state.system.role_of(username) or "operator"
    return {
        "username": username,
        "must_change_password": state.system.must_change_password(username),
        "role": role,
        "display_name": row.get("display_name"),
        # 是否被管理员授权可使用管理员配置的 AI API（管理员始终可用）
        "can_use_admin_ai": bool(role == "admin" or row.get("admin_ai")),
        # 管理员返回 None（不限主机）；受限账号返回其负责的主机列表
        "hosts": visible_hosts(username),
    }


@router.post("/change-password", summary="修改当前账号密码")
async def change_password(
    payload: ChangePasswordRequest, username: str = Depends(require_login)
) -> dict[str, object]:
    """凭旧密码设置新密码，返回新的登录令牌。

    改密会递增账号的令牌版本，此前签发的 JWT 全部立即失效（改密的常见动机正是令牌泄露）。
    为了不让当前这把会话被自己踢下线，这里直接把新令牌返回给前端。
    """
    _validate_new_password(payload.new_password)
    if payload.old_password == payload.new_password:
        raise HTTPException(status_code=400, detail="新密码不能与旧密码相同")
    assert state.system is not None
    if not state.system.change_password(username, payload.old_password, payload.new_password):
        raise HTTPException(status_code=400, detail="原密码不正确")
    token, expires_at = state.system.issue_token(username)
    logger.info("%s 已修改登录密码，旧令牌已失效", username)
    return {
        "message": "密码修改成功",
        "access_token": token,
        "expires_at": expires_at,
        "username": username,
        "must_change_password": False,
        "role": state.system.role_of(username) or "operator",
    }
