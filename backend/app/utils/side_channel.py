"""旁路执行器：让附加能力（审计、通知、剧本等）的异常只记日志，不影响主流程。"""
from __future__ import annotations

import logging
from contextlib import contextmanager
from typing import Iterator

logger = logging.getLogger(__name__)


@contextmanager
def side_channel(description: str, *, level: int = logging.WARNING) -> Iterator[None]:
    try:
        yield
    except Exception as exc:  # noqa: BLE001 - 旁路能力失败不应影响主流程
        logger.log(level, "%s失败：%s", description, exc)