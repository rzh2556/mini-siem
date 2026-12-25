"""资产自动发现：从日志 host 字段自动登记资产（内存缓存、批量落库、只登记不猜测、失败隔离）。"""
from __future__ import annotations

import asyncio
import logging
import threading
from datetime import datetime

from app.assets.store import AssetStore

logger = logging.getLogger(__name__)

# 这些 host 是采集方的兜底默认值，不是真实资产，一律不登记
IGNORED_HOSTNAMES = {"", "unknown", "localhost", "-"}

# 刷新 last_seen 的最小间隔：避免每批日志都写一次库（热点 host 会非常频繁）
TOUCH_INTERVAL_SECONDS = 300


class AssetDiscovery:

    def __init__(self, store: AssetStore, enabled: bool = True) -> None:
        self.store = store
        self._enabled = enabled
        self._lock = threading.Lock()
        # 已知主机名（资产 + 忽略列表）：命中即跳过，不再查库
        self._known: set[str] = set()
        self._load_error: str | None = None
        try:
            self._known = store.known_hostnames()
        except Exception as exc:  # noqa: BLE001 - 预热失败不应阻断服务启动
            self._load_error = str(exc)
            logger.error("资产缓存预热失败，自动发现将跳过已存在资产：%s", exc)
        logger.info("资产自动发现%s，已知主机名 %s 个", "已启用" if enabled else "已关闭", len(self._known))


    @property
    def enabled(self) -> bool:
        return self._enabled

    def set_enabled(self, value: bool) -> None:
        self._enabled = bool(value)
        logger.info("资产自动发现已%s", "开启" if value else "关闭")


    async def observe(self, hostnames: list[str], seen_at: datetime | None = None) -> list[str]:
        """记录一批日志里出现的主机名，返回本次新登记的资产；开关关闭时直接返回空列表。"""
        if not self._enabled or self._load_error:
            return []
        try:
            return await asyncio.to_thread(self._observe_sync, hostnames, seen_at)
        except Exception as exc:  # noqa: BLE001 - 资产登记失败不能影响日志入库
            logger.warning("资产自动发现失败（已跳过本批）：%s", exc)
            return []

    def _observe_sync(self, hostnames: list[str], seen_at: datetime | None) -> list[str]:
        candidates: list[str] = []
        with self._lock:
            for raw in hostnames:
                hostname = (raw or "").strip()
                if hostname.lower() in IGNORED_HOSTNAMES or hostname in self._known:
                    continue
                if hostname not in candidates:
                    candidates.append(hostname)
        if not candidates:
            return []

        created = self.store.create_discovered(candidates, seen_at=seen_at)
        with self._lock:
            # 无论是否真的新建成功（并发下可能被其它请求抢先建好），都视为已知，
            # 否则同一条脏数据会在每批日志上重复触发一次写库
            self._known.update(candidates)
        return created

    def refresh_hostname(self, hostname: str) -> None:
        hostname = (hostname or "").strip()
        if hostname:
            with self._lock:
                self._known.add(hostname)

    def forget_hostname(self, hostname: str) -> None:
        """把主机名从缓存移除使其可重新发现（解除忽略后调用）；删除资产时不应调用。"""
        hostname = (hostname or "").strip()
        if hostname:
            with self._lock:
                self._known.discard(hostname)

    def reload(self) -> None:
        try:
            known = self.store.known_hostnames()
        except Exception as exc:  # noqa: BLE001
            logger.warning("资产缓存刷新失败：%s", exc)
            return
        with self._lock:
            self._known = known

    def stats(self) -> dict[str, object]:
        return {
            "enabled": self._enabled,
            "known_hostnames": len(self._known),
            "error": self._load_error,
        }