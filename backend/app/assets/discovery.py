"""资产自动发现：从日志里的 host 字段自动登记资产。

设计要点（性能与正确性）：

1. **热路径零查库**：``process()`` 每批最多 2000 条事件，逐条查资产表会显著拖慢
   日志接收链路。这里在进程内维护一个「已知主机名」集合，判断是纯内存 O(1) 操作；
2. **批量落库**：只有集合外的新主机名才会被收集起来，每批末尾一次性
   ``INSERT OR IGNORE``，与现有 GeoIP 的批内去重思路一致；
3. **只发现不猜测**：新建资产的 asset_type 恒为 unknown、importance 恒为 3、
   status 恒为 unknown，不做任何基于主机名命名的类型推断；
4. **失败隔离**：发现失败只记日志并降级为「本轮不发现」，绝不向上抛异常——
   资产登记属于旁路能力，不能影响日志入库。
"""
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
    """资产管理自动发现的调度器（内存缓存 + 批量落库）。"""

    def __init__(self, store: AssetStore, enabled: bool = True) -> None:
        """初始化并预热缓存。

        预热只需读一次库（万级资产也只有几百 KB），之后判断全在内存里完成。
        """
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

    # ---------------- 开关 ----------------

    @property
    def enabled(self) -> bool:
        """自动发现总开关状态。"""
        return self._enabled

    def set_enabled(self, value: bool) -> None:
        """热切换开关（后台保存设置时调用，无需重启）。"""
        self._enabled = bool(value)
        logger.info("资产自动发现已%s", "开启" if value else "关闭")

    # ---------------- 主入口 ----------------

    async def observe(self, hostnames: list[str], seen_at: datetime | None = None) -> list[str]:
        """记录一批日志里出现的主机名，返回本次新登记的资产主机名。

        开关关闭或缓存预热失败时直接返回空列表（静默降级）。
        """
        if not self._enabled or self._load_error:
            return []
        try:
            return await asyncio.to_thread(self._observe_sync, hostnames, seen_at)
        except Exception as exc:  # noqa: BLE001 - 资产登记失败不能影响日志入库
            logger.warning("资产自动发现失败（已跳过本批）：%s", exc)
            return []

    def _observe_sync(self, hostnames: list[str], seen_at: datetime | None) -> list[str]:
        """同步实现：先在内存里筛出未知主机，再把它们批量落库。"""
        candidates: list[str] = []
        with self._lock:
            for raw in hostnames:
                hostname = (raw or "").strip()
                if hostname.lower() in IGNORED_HOSTNAMES or hostname in self._known:
                    continue
                # 同一批里重复出现的主机名只登记一次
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
        """把某个主机名标记为已知（手工新建资产后调用，避免下一批日志又去建一次）。"""
        hostname = (hostname or "").strip()
        if hostname:
            with self._lock:
                self._known.add(hostname)

    def forget_hostname(self, hostname: str) -> None:
        """把某个主机名从缓存移除，使其能重新被自动发现（解除忽略后调用）。

        注意：删除资产时**不应**调用本方法——删除会同时登记到忽略列表，
        该主机名仍需保持在「已知」集合里，否则下一批日志会立刻把它重建出来。
        """
        hostname = (hostname or "").strip()
        if hostname:
            with self._lock:
                self._known.discard(hostname)

    def reload(self) -> None:
        """重新从资产库载入缓存（忽略列表变更后调用）。"""
        try:
            known = self.store.known_hostnames()
        except Exception as exc:  # noqa: BLE001
            logger.warning("资产缓存刷新失败：%s", exc)
            return
        with self._lock:
            self._known = known

    def stats(self) -> dict[str, object]:
        """返回缓存自身的运行状态，便于排查「为什么没有自动发现」。"""
        return {
            "enabled": self._enabled,
            "known_hostnames": len(self._known),
            "error": self._load_error,
        }