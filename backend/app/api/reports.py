"""报表生成接口：阶段性安全报表与导出。"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response

from app.api.utils import require_api_token
from app.api.scope import visible_hosts
from app.ops.report import PERIODS, build_report, to_csv
from app.state import state

router = APIRouter(prefix="/reports", tags=["报表"], dependencies=[Depends(require_api_token)])


@router.get("/periods", summary="可用报表周期")
async def list_periods() -> dict[str, Any]:
    """返回日报 / 周报 / 月报的周期定义。"""
    return {
        "items": [
            {"value": key, "label": label, "days": days}
            for key, (label, days) in PERIODS.items()
        ]
    }


async def _generate(period: str, operator: str = "__api_token__") -> dict[str, Any]:
    """统一的报表生成入口（按账号可见主机范围过滤）。"""
    if state.storage is None:
        raise HTTPException(status_code=503, detail="存储后端尚未就绪")
    params = state.aggregator.risk_params if state.aggregator else None
    return await build_report(
        period,
        state.storage.search,
        state.storage.alert_index,
        state.storage.log_index_pattern,
        risk_params=params,
        ops=state.ops,
        hostnames=visible_hosts(operator),
    )


@router.get("", summary="生成安全报表")
async def generate_report(
    period: str = Query(default="weekly", pattern="^(daily|weekly|monthly)$"),
    operator: str = Depends(require_api_token),
) -> dict[str, Any]:
    """生成指定周期的安全报表（日报 / 周报 / 月报），非管理员只统计可见主机。"""
    return await _generate(period, operator)


@router.get("/export", summary="导出报表 CSV")
async def export_report(
    period: str = Query(default="weekly", pattern="^(daily|weekly|monthly)$"),
    operator: str = Depends(require_api_token),
) -> Response:
    """导出 CSV；文件名带日期，便于归档。"""
    report = await _generate(period, operator)
    content = to_csv(report)
    filename = f"siem-report-{report['period']}-{report['end'][:10]}.csv"
    # 加 UTF-8 BOM：否则 Excel 打开中文会乱码
    return Response(
        content="\ufeff" + content,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )