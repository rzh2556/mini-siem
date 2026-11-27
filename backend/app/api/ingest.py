"""日志上报接口：供采集 Agent、第三方脚本推送日志，以及后台上传日志文件解析。"""
from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, UploadFile

from app.api.utils import require_admin, require_agent_token, require_api_token
from app.config import settings
from app.models.schemas import (
    IngestEvent,
    IngestRequest,
    IngestResponse,
    UploadPreviewItem,
    UploadResult,
)
from app.normalize.parsers import build_event, guess_source_type
from app.engine.matcher import LOCAL_TZ
from app.state import state
from app.normalize.evtx_parser import is_evtx_content, parse_evtx

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/ingest", tags=["采集"])

MAX_EVENTS_PER_REQUEST = 2000
# 上传大小/条数上限默认值集中在 config.Settings，可在系统设置中热调整
UPLOAD_CHUNK = 1024 * 1024
UPLOAD_BATCH = 1000
PREVIEW_SIZE = 5
# 允许来源类型：与 models.schemas.SourceType 保持同步（新增类型时两处都要改）。
# 前半是主机侧日志，后半是网络与安全设备日志。
VALID_SOURCE_TYPES = {
    "auto", "nginx", "apache", "ssh", "linux", "windows", "syslog", "unknown",
    "firewall", "ids", "vpn", "waf", "cef", "leef",
}
# /ingest/raw 的日志类型必须显式合法：非法值会让 build_event 逐条抛异常并被吞掉，
# 最终表现为 200 + accepted=0，采集方无法察觉自己写错了类型。
RAW_SOURCE_TYPES = {
    "nginx", "apache", "ssh", "linux", "windows", "syslog", "unknown",
    "firewall", "ids", "vpn", "waf", "cef", "leef",
}


@router.post("", response_model=IngestResponse, summary="批量上报日志")
async def ingest_batch(
    payload: IngestRequest, _: None = Depends(require_agent_token)
) -> IngestResponse:
    """接收 Agent 上报的一批日志事件并送入检测管道。"""
    if len(payload.events) > MAX_EVENTS_PER_REQUEST:
        # 明确报错而不是静默截断：采集方能据此拆批重发，而不是永远丢掉尾部数据
        raise HTTPException(
            status_code=413,
            detail=(
                f"单次上报事件数 {len(payload.events)} 超过上限 {MAX_EVENTS_PER_REQUEST}，"
                "请拆分后重试"
            ),
        )
    return await state.pipeline.process(
        payload.host, payload.source_type, payload.events, realtime=True
    )


@router.post("/raw", response_model=IngestResponse, summary="上报原始文本日志")
async def ingest_raw(
    request: Request,
    host: str = Query(default="unknown", description="日志来源主机名"),
    source_type: str = Query(default="syslog", description="日志类型: nginx/apache/ssh/windows/syslog"),
    _: None = Depends(require_agent_token),
) -> IngestResponse:
    """接收纯文本日志（每行一条），便于用 curl / rsyslog 快速接入。"""
    if source_type not in RAW_SOURCE_TYPES:
        raise HTTPException(
            status_code=400,
            detail=f"不支持的日志类型: {source_type}（可选：{', '.join(sorted(RAW_SOURCE_TYPES))}）",
        )
    body = (await request.body()).decode("utf-8", errors="ignore")
    events = [IngestEvent(raw=line) for line in body.splitlines() if line.strip()]
    if len(events) > MAX_EVENTS_PER_REQUEST:
        raise HTTPException(
            status_code=413,
            detail=(
                f"单次上报行数 {len(events)} 超过上限 {MAX_EVENTS_PER_REQUEST}，请拆分后重试"
            ),
        )
    return await state.pipeline.process(host, source_type, events, realtime=True)


async def _read_upload(file: UploadFile) -> bytes:
    """分块读取上传文件，超过大小上限时抛出 413。"""
    max_bytes = settings.max_upload_mb * 1024 * 1024
    chunks: list[bytes] = []
    size = 0
    while True:
        chunk = await file.read(UPLOAD_CHUNK)
        if not chunk:
            break
        size += len(chunk)
        if size > max_bytes:
            raise HTTPException(
                status_code=413,
                detail=(
                    f"文件超过 {settings.max_upload_mb}MB 上限（可在“系统设置”中调大 max_upload_mb，"
                    "或将大文件按天/按通道切分后分批上传）"
                ),
            )
        chunks.append(chunk)
    return b"".join(chunks)


def _decode_text(raw: bytes) -> str:
    """把文件内容解码成文本，自动兼容 UTF-16（带 BOM）与 GBK 编码。"""
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16", errors="ignore")
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    for encoding in ("utf-8", "gbk"):
        try:
            return raw.decode(encoding)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="ignore")


def _build_preview(host: str, source_type: str, events: list[IngestEvent]) -> list[UploadPreviewItem]:
    """对前若干条事件做解析预览，并标注命中的规则 ID。"""
    preview: list[UploadPreviewItem] = []
    for item in events[:PREVIEW_SIZE]:
        event = build_event(host, source_type, item.raw, item.fields)
        if item.timestamp:
            # 与入库管道保持一致：无时区的采集时间按本地时区理解
            ts = item.timestamp
            event.timestamp = ts if ts.tzinfo else ts.replace(tzinfo=LOCAL_TZ)
        hits = state.engine.evaluate(event)
        preview.append(
            UploadPreviewItem(
                timestamp=event.timestamp,
                src_ip=event.src_ip,
                user=event.user,
                level=event.level,
                message=(event.url or event.message or item.raw)[:200],
                matched=[hit.rule.id for hit in hits],
            )
        )
    return preview


async def _process_events(
    host: str, source_type: str, events: list[IngestEvent], batch_id: str | None = None
) -> tuple[int, int]:
    """分批把解析出的事件送入检测管道，返回 (入库数, 新增告警数)。"""
    accepted = 0
    alerts = 0
    for index in range(0, len(events), UPLOAD_BATCH):
        result = await state.pipeline.process(
            host, source_type, events[index : index + UPLOAD_BATCH], batch_id
        )
        accepted += result.accepted
        alerts += result.alerts
    return accepted, alerts


async def _record_batch(
    batch_id: str,
    filename: str,
    host: str,
    source_type: str,
    total: int,
    accepted: int,
    alerts: int,
    size_bytes: int,
) -> None:
    """记录本次上传批次元数据，供检索页“上传记录”中查看与整批删除。"""
    now = datetime.now(timezone.utc)
    await state.storage.record_upload_batch(
        {
            "batch_id": batch_id,
            "filename": filename,
            "host": host,
            "source_type": source_type,
            "total": total,
            "accepted": accepted,
            "alerts": alerts,
            "size_bytes": size_bytes,
            "created_at": now.isoformat(),
            "created_at_epoch": int(now.timestamp()),
        }
    )


@router.post("/upload", response_model=UploadResult, summary="上传日志文件并解析")
async def upload_log_file(
    file: UploadFile = File(..., description="文本日志或 Windows .evtx 事件日志文件"),
    host: str = Form(default="upload", description="日志来源主机名"),
    source_type: str = Form(default="auto", description="日志类型，auto 表示自动识别"),
    _: None = Depends(require_admin),
) -> UploadResult:
    """接收上传的日志文件，按类型解析后送入检测管道，返回解析统计与结果预览。

    支持两类输入：
    1. 文本日志（Nginx/Apache/SSH/Syslog 等），按行解析；
    2. Windows 事件日志 .evtx 二进制文件，跨平台解析为结构化事件后按 Windows 规则检测。
    """
    if source_type not in VALID_SOURCE_TYPES:
        raise HTTPException(status_code=400, detail=f"不支持的日志类型: {source_type}")

    raw = await _read_upload(file)
    if not raw:
        raise HTTPException(status_code=400, detail="文件内容为空")

    filename = file.filename or "upload.log"
    # 本次上传的批次号：写入每条日志，之后可按批次整体删除
    batch_id = uuid.uuid4().hex[:12]
    size_bytes = len(raw)

    # ---------------- EVTX 分支：Windows 事件日志二进制 ----------------
    if filename.lower().endswith(".evtx") or is_evtx_content(raw):
        if source_type not in ("auto", "windows"):
            raise HTTPException(status_code=400, detail="EVTX 文件的日志类型必须为 windows（或 auto）")
        try:
            parsed_events, skipped = parse_evtx(raw, settings.max_upload_lines)
        except ImportError as exc:
            raise HTTPException(status_code=500, detail="服务端缺少 python-evtx 依赖，无法解析 EVTX 文件") from exc
        except Exception as exc:  # 文件整体无法识别时给出明确提示
            raise HTTPException(status_code=400, detail=f"EVTX 文件解析失败：{exc}") from exc

        events = [
            IngestEvent(raw=item["raw"], fields=item["fields"], timestamp=item["timestamp"])
            for item in parsed_events
        ]
        accepted, alerts = await _process_events(host, "windows", events, batch_id)
        total_lines = len(events) + skipped
        # parse_evtx 到达上限就 break，剩余记录没有被读取。用户需要知道"库里只有这么多条"
        # 是文件本身的全部内容，还是被上限截断了，否则会误判为解析失败。
        truncated = len(parsed_events) >= settings.max_upload_lines > 0
        await _record_batch(
            batch_id, filename, host, "windows", total_lines, accepted, alerts, size_bytes
        )
        return UploadResult(
            batch_id=batch_id,
            filename=filename,
            source_type="windows",
            auto_detected=True,
            total_lines=total_lines,
            accepted=accepted,
            skipped=skipped,
            alerts=alerts,
            truncated=truncated,
            dropped_lines=0,
            preview=_build_preview(host, "windows", events),
        )

    # ---------------- 文本日志分支 ----------------
    text = _decode_text(raw)
    if "\x00" in text[:4000]:
        raise HTTPException(
            status_code=400,
            detail="检测到不支持的二进制文件（仅支持文本日志与 Windows .evtx 事件日志）",
        )

    all_lines = text.splitlines()
    lines = [line.strip() for line in all_lines if line.strip()]
    if not lines:
        raise HTTPException(status_code=400, detail="文件中没有有效的日志行")

    auto_detected = source_type == "auto"
    resolved_type = guess_source_type(filename, text) if auto_detected else source_type
    if resolved_type == "unknown":
        resolved_type = "syslog"  # 无法识别时按通用 syslog 处理，解析器会自动尝试访问日志格式

    processed = lines[: settings.max_upload_lines]
    events = [IngestEvent(raw=line) for line in processed]
    accepted, alerts = await _process_events(host, resolved_type, events, batch_id)
    # 因超过 max_upload_lines 被丢弃的行数必须单独计数并回传，否则用户无法区分
    # “解析失败”与“超限未处理”，会误以为文件已全部入库。
    dropped = max(0, len(lines) - len(processed))
    skipped = len(all_lines) - len(processed)
    if dropped:
        logger.warning(
            "上传文件 %s 有效行数 %s 超过上限 max_upload_lines=%s，已丢弃尾部 %s 行",
            filename,
            len(lines),
            settings.max_upload_lines,
            dropped,
        )
    await _record_batch(
        batch_id, filename, host, resolved_type, len(all_lines), accepted, alerts, size_bytes
    )

    return UploadResult(
        batch_id=batch_id,
        filename=filename,
        source_type=resolved_type,
        auto_detected=auto_detected,
        total_lines=len(all_lines),
        accepted=accepted,
        skipped=skipped,
        alerts=alerts,
        truncated=dropped > 0,
        dropped_lines=dropped,
        preview=_build_preview(host, resolved_type, events),
    )
