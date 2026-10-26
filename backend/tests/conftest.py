"""pytest 公共配置。

职责：
1. 把 ``backend/`` 放到 ``sys.path`` 首位，让测试可以直接 ``import app``，
   不依赖当前工作目录或 rootdir 的 import 模式。
2. 保证测试期间存在可写临时目录。Windows 沙箱里系统 TEMP 可能不可写，
   pytest 的 ``tmp_path`` 会在建目录时直接报错，这里在启动阶段兜底切到
   仓库根目录下的 ``.tmp/``。
"""
from __future__ import annotations

import os
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))


def _probe_writable(path: Path) -> bool:
    """尝试在目录里创建并删除一个探针文件，判断是否可写。"""
    try:
        path.mkdir(parents=True, exist_ok=True)
        probe = path / ".pytest-write-probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        return True
    except OSError:
        return False


def _ensure_writable_temp() -> None:
    current = os.environ.get("TEMP") or os.environ.get("TMP")
    if current and _probe_writable(Path(current)):
        return
    fallback = BACKEND_DIR.parent / ".tmp"
    if _probe_writable(fallback):
        os.environ["TEMP"] = str(fallback)
        os.environ["TMP"] = str(fallback)
        tempfile.tempdir = str(fallback)


_ensure_writable_temp()

import pytest  # noqa: E402  (必须在 sys.path 调整之后导入项目模块)

from app.models.schemas import LogEvent, Rule  # noqa: E402


@pytest.fixture
def event_factory():
    """构造带默认值的 LogEvent；测试只覆盖自己关心的字段。"""

    def make(**overrides):
        data = {
            "timestamp": datetime(2024, 10, 10, 2, 0, tzinfo=timezone.utc),
            "host": "web01",
            "source_type": "nginx",
            "level": "info",
        }
        data.update(overrides)
        return LogEvent(**data)

    return make


@pytest.fixture
def rule_factory():
    """构造带默认值的 Rule；id 同时也是 name，便于断言。"""

    def make(rule_id: str = "rule-1", **overrides):
        data = {"id": rule_id, "name": rule_id}
        data.update(overrides)
        return Rule(**data)

    return make
