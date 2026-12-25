"""版本与构建信息：手工维护的语义版本（BASE_VERSION）与 git 推导的提交信息（或 APP_VERSION）合并。"""
from __future__ import annotations

import logging
import os
import subprocess
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from app import __version__

logger = logging.getLogger(__name__)

REPO_ROOT = Path(__file__).resolve().parents[2]
GIT_TIMEOUT = 3


@dataclass(frozen=True)
class VersionInfo:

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
        return {
            "version": self.version,
            "base_version": self.base,
            "commit": self.commit,
            "commit_date": self.commit_date,
            "dirty": self.dirty,
        }


def _git(*args: str) -> str:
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
    output = _git("status", "--porcelain", "--untracked-files=no")
    return bool(output)


@lru_cache(maxsize=1)
def get_version_info() -> VersionInfo:
    base = __version__
    explicit = os.environ.get("APP_VERSION", "").strip()
    if explicit:
        return VersionInfo(version=explicit, base=base, commit="", commit_date="", dirty=False)

    commit = _git("rev-parse", "--short", "HEAD")
    if not commit:
        return VersionInfo(version=base, base=base, commit="", commit_date="", dirty=False)

    commit_date = _git("log", "-1", "--format=%cs")
    dirty = _detect_dirty()
    version = f"{base}+{commit}" + (".dirty" if dirty else "")
    return VersionInfo(version=version, base=base, commit=commit, commit_date=commit_date, dirty=dirty)


def version_string() -> str:
    return get_version_info().version


def startup_banner() -> str:
    info = get_version_info()
    date = f"（提交于 {info.commit_date}）" if info.commit_date else ""
    return f"v{info.version}{date}"
