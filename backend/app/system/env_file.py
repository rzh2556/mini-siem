"""把后台保存的运行参数同步回写 .env；仅在 .env 已存在且可写时回写，失败不影响主流程。"""
from __future__ import annotations

import logging
from pathlib import Path

logger = logging.getLogger(__name__)


def default_env_path() -> Path:
    """返回默认的 .env 路径：本文件位于 backend/app/system/ 下，向上三级即项目根目录。"""
    return Path(__file__).resolve().parents[3] / ".env"


def _format_value(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value).replace("\r", " ").replace("\n", " ")


def update_env_file(path: Path, updates: dict[str, object]) -> bool:
    if not updates:
        return True
    if not path.exists():
        logger.info("未找到 .env(%s)，本次仅保存到系统库", path)
        return False

    upper = {key.upper(): _format_value(value) for key, value in updates.items()}
    try:
        original = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        logger.warning("读取 .env 失败(%s)，跳过回写: %s", path, exc)
        return False

    handled: set[str] = set()
    result: list[str] = []
    for line in original:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            result.append(line)
            continue
        key = stripped.split("=", 1)[0].strip().upper()
        if key in upper and key not in handled:
            result.append(f"{key}={upper[key]}")
            handled.add(key)
        else:
            result.append(line)

    missing = [key for key in upper if key not in handled]
    if missing:
        if result and result[-1].strip():
            result.append("")
        result.append("# ---- 由后台同步写入 ----")
        result.extend(f"{key}={upper[key]}" for key in missing)

    # 原子写入：先写临时文件再替换，避免中途失败损坏 .env
    try:
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text("\n".join(result) + "\n", encoding="utf-8")
        tmp.replace(path)
    except OSError as exc:
        logger.warning("写入 .env 失败(%s)，配置仍已保存到系统库: %s", path, exc)
        return False
    logger.info("运行参数已同步回写 .env: %s（%d 项）", path, len(upper))
    return True
