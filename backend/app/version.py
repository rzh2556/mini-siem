"""版本与构建信息：把「手工维护的语义版本」和「自动从 git 推导的提交信息」合起来。

以前版本号是写死在 ``app/__init__.py`` 里的常量，改了多少代码界面上都显示同一个
版本，看不出服务器跑的是哪一份代码。现在统一走这里：

* ``BASE_VERSION``（即 ``app.__version__``）只在发版时按 语义化版本 递增；
* ``+短哈希`` 与提交日期在启动时从 git 自动读取，无需手工维护；
* 容器/压缩包等没有 git 的场景，可用环境变量 ``APP_VERSION`` 显式指定；
* 两者都没有时只显示语义版本，不编造提交号。
"""
from __future__ import annotations

import logging
import os
import subprocess
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from app import __version__

logger = logging.getLogger(__name__)

# 仓库根目录：app/version.py -> app -> backend -> <repo root>
REPO_ROOT = Path(__file__).resolve().parents[2]
GIT_TIMEOUT = 3


@dataclass(frozen=True)
class VersionInfo:
    """对外暴露的版本信息。"""

    version: str
    """完整版本号，形如 ``1.1.0+a11ff8a``；无 git 信息时就是纯语义版本。"""

    base: str
    """手工维护的语义版本，形如 ``1.1.0``。"""

    commit: str
    """提交短哈希；取不到时为空串。"""

    commit_date: str
    """提交日期（YYYY-MM-DD）；取不到时为空串。"""

    dirty: bool
    """工作区是否存在未提交改动（仅开发环境会出现）。"""

    def as_dict(self) -> dict[str, object]:
        """转成可直接塞进接口响应的字典。"""
        return {
            "version": self.version,
            "base_version": self.base,
            "commit": self.commit,
            "commit_date": self.commit_date,
            "dirty": self.dirty,
        }


def _git(*args: str) -> str:
    """执行一条 git 命令并返回去空白的 stdout；任何失败都返回空串。"""
    try:
        completed = subprocess.run(  # noqa: S603 - 参数固定，不拼接用户输入
            ["git", "-C", str(REPO_ROOT), *args],
            capture_output=True,
            text=True,
            timeout=GIT_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    if completed.returncode != 0:
        return ""
    return completed.stdout.strip()


def _detect_dirty() -> bool:
    """判断工作区是否有未提交改动（仅用于开发环境提示）。"""
    output = _git("status", "--porcelain", "--untracked-files=no")
    return bool(output)


@lru_cache(maxsize=1)
def get_version_info() -> VersionInfo:
    """读取并缓存版本信息（进程内只探测一次 git）。"""
    base = __version__
    # 容器构建、离线部署等场景可显式注入，优先级最高
    explicit = os.environ.get("APP_VERSION", "").strip()
    if explicit:
        return VersionInfo(version=explicit, base=base, commit="", commit_date="", dirty=False)

    commit = _git("rev-parse", "--short", "HEAD")
    if not commit:
        # 没有 git（镜像内 / 源码压缩包）：只报语义版本
        return VersionInfo(version=base, base=base, commit="", commit_date="", dirty=False)

    commit_date = _git("log", "-1", "--format=%cs")
    dirty = _detect_dirty()
    version = f"{base}+{commit}" + (".dirty" if dirty else "")
    return VersionInfo(version=version, base=base, commit=commit, commit_date=commit_date, dirty=dirty)


def version_string() -> str:
    """返回完整版本号，供响应模型直接使用。"""
    return get_version_info().version


def startup_banner() -> str:
    """启动日志用的版本描述。"""
    info = get_version_info()
    date = f"（提交于 {info.commit_date}）" if info.commit_date else ""
    return f"v{info.version}{date}"
