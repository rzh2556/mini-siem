"""旁路执行器：让「失败也不影响主流程」的附加能力共用一段错误处理。

典型场景：审计落库、静默打标、通知发送、剧本执行、缓存刷新——这些能力挂掉
不应该让日志接收或接口请求失败，只需要在日志里留下痕迹。原先这类代码在项目
里散落了二三十处各自重复的 ``try/except + logger.warning``。
"""
from __future__ import annotations

import logging
from contextlib import contextmanager
from typing import Iterator

logger = logging.getLogger(__name__)


@contextmanager
def side_channel(description: str, *, level: int = logging.WARNING) -> Iterator[None]:
    """执行一段旁路逻辑，抛出的异常只记日志，不向上传播。

    用法::

        with side_channel("标记静默告警"):
            await self.storage.update_alert(alert_id, {...})

        with side_channel("风险分回写", level=logging.DEBUG):
            await storage.update_alert(alert_id, {"risk_score": value})

    注意：
    * 只捕获 ``Exception``；``asyncio.CancelledError`` 等 ``BaseException``
      仍会正常传播，不会把取消/退出信号吞掉；
    * ``description`` 只需写动作本身（如「标记静默告警」），日志会自动补
      「失败：<原因>」，避免各处措辞不一致。
    """
    try:
        yield
    except Exception as exc:  # noqa: BLE001 - 旁路能力失败不应影响主流程
        logger.log(level, "%s失败：%s", description, exc)