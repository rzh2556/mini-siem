"""检测规则管理接口：查询、在线调整、后台自定义规则的增删改、Sigma 规则导入。"""
from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from app.api.utils import require_admin, require_api_token
from app.engine.rule_loader import rule_to_dict
from app.engine.sigma import SigmaItemResult, convert_sigma_content
from app.models.schemas import (
    Rule,
    RuleUpdate,
    SigmaImportDocument,
    SigmaImportItem,
    SigmaImportRequest,
    SigmaImportResponse,
)
from app.state import state

router = APIRouter(prefix="/rules", tags=["规则"], dependencies=[Depends(require_api_token)])

# 自定义规则 ID 只允许小写字母、数字、中划线与下划线，防止异常字符写入文件名或日志
RULE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,63}$")


def _rule_payload(rule: Rule) -> dict[str, Any]:
    data = rule_to_dict(rule)
    data["managed"] = state.loader.is_managed(rule.id)
    return data


def _refresh_engine() -> None:
    state.engine.set_rules(state.loader.rules)


@router.get("", summary="获取规则列表")
async def list_rules() -> dict[str, Any]:
    rules = [_rule_payload(rule) for rule in state.loader.rules]
    return {
        "total": len(rules),
        "enabled": sum(1 for r in rules if r["enabled"]),
        "items": rules,
    }


@router.post("", summary="新增自定义规则", dependencies=[Depends(require_admin)])
async def create_rule(payload: Rule) -> dict[str, Any]:
    if not RULE_ID_RE.match(payload.id):
        raise HTTPException(status_code=400, detail="规则 ID 需为 2~64 位小写字母、数字、中划线或下划线")
    if any(rule.id == payload.id for rule in state.loader.rules):
        raise HTTPException(status_code=409, detail=f"规则 ID 已存在：{payload.id}")
    if not payload.all_of and not payload.any_of:
        raise HTTPException(status_code=400, detail="请至少配置一个匹配条件（all_of 或 any_of）")
    try:
        rule = state.loader.upsert_managed(payload)
    except Exception as exc:  # 写盘/加载失败时返回明确错误，不吞异常
        raise HTTPException(status_code=500, detail=f"规则保存失败：{exc}") from exc
    _refresh_engine()
    return _rule_payload(rule)


@router.put("/{rule_id}", summary="修改自定义规则", dependencies=[Depends(require_admin)])
async def replace_rule(rule_id: str, payload: Rule) -> dict[str, Any]:
    if payload.id != rule_id:
        raise HTTPException(status_code=400, detail="请求体中的规则 ID 与路径不一致")
    if not state.loader.is_managed(rule_id):
        raise HTTPException(status_code=400, detail="内置规则仅支持启停与等级/阈值调整，不能整体修改")
    if not payload.all_of and not payload.any_of:
        raise HTTPException(status_code=400, detail="请至少配置一个匹配条件（all_of 或 any_of）")
    try:
        rule = state.loader.upsert_managed(payload)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"规则保存失败：{exc}") from exc
    _refresh_engine()
    return _rule_payload(rule)


@router.delete("/{rule_id}", summary="删除自定义规则", dependencies=[Depends(require_admin)])
async def delete_rule(rule_id: str) -> dict[str, bool]:
    if not state.loader.is_managed(rule_id):
        raise HTTPException(status_code=400, detail="内置规则不能删除，可在列表中停用")
    if not state.loader.delete_managed(rule_id):
        raise HTTPException(status_code=404, detail="规则不存在")
    _refresh_engine()
    return {"deleted": True}


@router.patch("/{rule_id}", summary="调整规则配置", dependencies=[Depends(require_admin)])
async def update_rule(rule_id: str, payload: RuleUpdate) -> dict[str, Any]:
    rule = state.loader.update(rule_id, payload.enabled, payload.severity, payload.threshold)
    if rule is None:
        raise HTTPException(status_code=404, detail="规则不存在")
    _refresh_engine()
    return _rule_payload(rule)


@router.post("/reload", summary="重新加载规则", dependencies=[Depends(require_admin)])
async def reload_rules() -> dict[str, int]:
    count = state.pipeline.reload_rules()
    return {"loaded": count}


# 批量导入上限：防止单个请求塞入过大内容拖垮进程
MAX_SIGMA_IMPORT_DOCUMENTS = 500
MAX_SIGMA_IMPORT_BYTES = 32 * 1024 * 1024


@router.post(
    "/import-sigma",
    response_model=SigmaImportResponse,
    summary="导入 Sigma 规则（YAML）",
    dependencies=[Depends(require_admin)],
)
async def import_sigma_rules(payload: SigmaImportRequest) -> SigmaImportResponse:
    """导入 Sigma 规则：支持粘贴单段 YAML（--- 分隔多文档）或 documents 批量（每个文件独立解析）。

    批量模式下单个文件 YAML 语法错误只会让该文件对应结果失败，不影响其它文件。
    """
    docs: list[SigmaImportDocument] = []
    if payload.content.strip():
        docs.append(SigmaImportDocument(name="", content=payload.content))
    for doc in payload.documents or []:
        if doc.content.strip():
            docs.append(doc)
    if not docs:
        raise HTTPException(status_code=400, detail="导入内容为空，请先选择 Sigma YAML 文件或粘贴规则内容")
    if len(docs) > MAX_SIGMA_IMPORT_DOCUMENTS:
        raise HTTPException(
            status_code=413,
            detail=f"单次最多导入 {MAX_SIGMA_IMPORT_DOCUMENTS} 个文件，请分批导入",
        )
    if sum(len(doc.content.encode("utf-8", "ignore")) for doc in docs) > MAX_SIGMA_IMPORT_BYTES:
        raise HTTPException(status_code=413, detail="导入内容总大小超过 32MB，请分批导入")

    # 按文档逐一解析：每个文件独立转换，错误互不影响
    converted_items: list[tuple[str, Any, dict[str, Rule]]] = []
    if len(docs) == 1 and docs[0].name == "":
        converted = convert_sigma_content(docs[0].content)
        converted_items.append(("", converted, {rule.id: rule for rule in converted.rules}))
    else:
        for index, doc in enumerate(docs, start=1):
            # 把多个 YAML 文档用 --- 合并后调用（yaml.safe_load_all 支持）；若是单个文件的错误也不影响其它文件
            converted = convert_sigma_content(doc.content)
            if not converted.items:
                converted.items.append(
                    SigmaItemResult(title=(doc.name or f"文件 {index}"), status="error", error="未识别到任何 Sigma 规则文档")
                )
            converted_items.append((doc.name or f"文件 {index}", converted, {rule.id: rule for rule in converted.rules}))
    if not any(converted.items for _, converted, _ in converted_items):
        raise HTTPException(status_code=400, detail="未在内容中识别到任何 Sigma 规则文档")

    existing = {rule.id: rule for rule in state.loader.rules}
    to_write: dict[str, Rule] = {}
    response = SigmaImportResponse()
    # 同一批导入中可能多次出现同一个 rule id（重复文件/相同 sigma id）：以最后一次可写入的版本为准
    seen_in_batch: dict[str, str | None] = {}

    for source, converted, rules_by_id in converted_items:
        for item in converted.items:
            result_item = SigmaImportItem(
                title=item.title,
                sigma_id=item.sigma_id,
                severity=item.severity,
                warnings=item.warnings,
                source=source,
            )
            if item.status == "error":
                result_item.status = "error"
                result_item.error = item.error
                response.failed += 1
                response.items.append(result_item)
                continue

            target_rules = [rules_by_id[rid] for rid in item.rule_ids if rid in rules_by_id]
            skipped_ids: list[str] = []
            writable: list[Rule] = []
            for rule in target_rules:
                current = existing.get(rule.id)
                in_batch = rule.id in seen_in_batch
                if current is None and not in_batch:
                    writable.append(rule)
                    continue
                # 批量重复：后出现的版本覆盖前面的；不勾选覆盖时跳过重复项，避免同一 ID 写多次
                if not in_batch and state.loader.is_managed(rule.id) and payload.overwrite:
                    writable.append(rule)
                    continue
                if current is None and in_batch:
                    if payload.overwrite:
                        writable.append(rule)
                    else:
                        skipped_ids.append(f"{rule.id}: 与本批前面的规则 ID 重复（未勾选覆盖更新）")
                    continue
                if state.loader.is_managed(rule.id) and payload.overwrite:
                    writable.append(rule)  # 覆盖更新已有自定义规则
                else:
                    reason = "内置规则 ID 冲突，不可覆盖" if not state.loader.is_managed(rule.id) else "规则已存在（未勾选覆盖更新）"
                    skipped_ids.append(f"{rule.id}: {reason}")

            if not writable:
                result_item.status = "skipped"
                result_item.error = "；".join(skipped_ids) or "规则已存在"
                result_item.rule_ids = item.rule_ids
                response.skipped += 1
            else:
                for rule in writable:
                    to_write[rule.id] = rule
                    seen_in_batch[rule.id] = source
                result_item.status = "imported"
                result_item.rule_ids = [rule.id for rule in writable]
                if skipped_ids:
                    result_item.warnings.append("部分拆分规则被跳过：" + "；".join(skipped_ids))
                response.imported += 1
            response.items.append(result_item)

    if to_write:
        try:
            state.loader.upsert_managed_batch(list(to_write.values()))
        except Exception as exc:  # 写盘失败需明确报错，避免前端误以为导入成功
            raise HTTPException(status_code=500, detail=f"规则写入失败：{exc}") from exc
        _refresh_engine()
    return response
