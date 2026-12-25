"""日志上报接口：Agent 上报、纯文本接入与日志文件上传解析。"""
from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, UploadFile

from app.api.utils import require_admin, require_agent_token, require_api_token
from app.config import settings
from app.engine.ingest_envelope import EnvelopeError, sha256_hex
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
    if settings.agent_ingest_encryption_required:
        raise HTTPException(
            status_code=426,
            detail="服务端已开启加密上报：请升级 Agent 并改走 /api/v1/ingest/encrypted 数字信封上报",
        )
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


@router.post("/encrypted", response_model=IngestResponse, summary="加密上报日志（数字信封）")
async def ingest_encrypted(
    envelope: dict[str, Any], _: None = Depends(require_agent_token)
) -> IngestResponse:
    """接收 RSA-OAEP + AES-256-GCM 数字信封，校验四份哈希后解密入库。

    任一步失败（密文哈希、RSA 密钥、GCM 标签、明文哈希、时间窗、重放）都会返回 4xx
    并记录失败原因；只有全部校验通过才会调用 pipeline.process 入库。
    """
    crypto = state.ingest_crypto
    if crypto is None:
        raise HTTPException(status_code=503, detail="加密上报模块尚未就绪")
    record: dict[str, Any] = {"agent_id": str(envelope.get("agent_id") or "")}
    try:
        payload, record = crypto.open_envelope(envelope)
    except EnvelopeError as exc:
        record.update({"status": "failed", "error": f"{exc.code}: {exc}"})
        if state.system is not None:
            state.system.record_ingest_envelope(record)
        logger.warning("加密上报校验失败：%s", exc)
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001
        record.update({"status": "failed", "error": str(exc)[:300]})
        if state.system is not None:
            state.system.record_ingest_envelope(record)
        raise HTTPException(status_code=400, detail=f"加密上报处理失败：{exc}") from exc

    events = payload.get("events")
    host = str(payload.get("host") or "unknown")
    source_type = str(payload.get("source_type") or "unknown")
    if not isinstance(events, list) or not events:
        record.update({"status": "failed", "error": "events_missing"})
        if state.system is not None:
            state.system.record_ingest_envelope(record)
        raise HTTPException(status_code=400, detail="加密载荷缺少 events 列表")
    if len(events) > MAX_EVENTS_PER_REQUEST:
        record.update({"status": "failed", "error": "too_many_events"})
        if state.system is not None:
            state.system.record_ingest_envelope(record)
        raise HTTPException(status_code=413, detail=f"单次上报事件数 {len(events)} 超过上限 {MAX_EVENTS_PER_REQUEST}，请拆分后重试")
    try:
        parsed_payload = IngestRequest.model_validate(
            {"host": host, "source_type": source_type, "events": events}
        )
    except Exception as exc:  # noqa: BLE001
        record.update({"status": "failed", "error": "payload_invalid"})
        if state.system is not None:
            state.system.record_ingest_envelope(record)
        raise HTTPException(status_code=400, detail=f"加密载荷事件格式错误：{exc}") from exc
    result = await state.pipeline.process(
        parsed_payload.host, parsed_payload.source_type, parsed_payload.events, realtime=True
    )
    record.update({
        "accepted": result.accepted,
        "alerts": result.alerts,
        "status": "ok",
        "error": "",
    })
    if state.system is not None:
        state.system.record_ingest_envelope(record)
    return result


@router.post("/raw", response_model=IngestResponse, summary="上报原始文本日志")
async def ingest_raw(
    request: Request,
    host: str = Query(default="unknown", description="日志来源主机名"),
    source_type: str = Query(default="syslog", description="日志类型: nginx/apache/ssh/windows/syslog"),
    _: None = Depends(require_agent_token),
) -> IngestResponse:
    if settings.agent_ingest_encryption_required:
        raise HTTPException(
            status_code=426,
            detail="服务端已开启加密上报：明文 /ingest/raw 已停用，请使用 /api/v1/ingest/encrypted 或页面手动上传",
        )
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
    preview: list[UploadPreviewItem] = []
    for item in events[:PREVIEW_SIZE]:
        event = build_event(host, source_type, item.raw, item.fields)
        if item.timestamp:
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
    """接收上传的日志文件（文本日志或 .evtx）并送入检测管道，返回统计与预览。"""
    if source_type not in VALID_SOURCE_TYPES:
        raise HTTPException(status_code=400, detail=f"不支持的日志类型: {source_type}")

    raw = await _read_upload(file)
    if not raw:
        raise HTTPException(status_code=400, detail="文件内容为空")

    filename = file.filename or "upload.log"
    batch_id = uuid.uuid4().hex[:12]
    size_bytes = len(raw)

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
