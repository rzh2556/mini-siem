"""Elasticsearch 存储层：负责索引模板初始化、日志/告警的写入与检索。"""
from __future__ import annotations

import hashlib
import json
import logging
from datetime import datetime, timezone
from typing import Any

from elasticsearch import AsyncElasticsearch, NotFoundError

logger = logging.getLogger(__name__)

# bulk 分块：单次请求最多 BULK_CHUNK_DOCS 条文档或约 BULK_CHUNK_BYTES 字节，
# 避免一次性提交超过 ES 的 http.max_content_length（默认 100MB）导致整批失败
BULK_CHUNK_DOCS = 500
BULK_CHUNK_BYTES = 5 * 1024 * 1024

# from + size 的上限：ES 默认 index.max_result_window = 10000，超过会直接报错
MAX_FROM = 10000

# 日志索引 mapping：字符串统一使用 keyword 便于聚合，正文类字段使用 text
LOG_MAPPING: dict[str, Any] = {
    "properties": {
        "@timestamp": {"type": "date"},
        "host": {"type": "keyword"},
        "source_type": {"type": "keyword"},
        "level": {"type": "keyword"},
        "src_ip": {"type": "keyword"},
        "dst_ip": {"type": "keyword"},
        "src_port": {"type": "integer"},
        "dst_port": {"type": "integer"},
        "user": {"type": "keyword"},
        "method": {"type": "keyword"},
        "url": {"type": "text", "fields": {"keyword": {"type": "keyword", "ignore_above": 1024}}},
        "path": {"type": "keyword"},
        "query": {"type": "text"},
        "status_code": {"type": "integer"},
        "user_agent": {"type": "text", "fields": {"keyword": {"type": "keyword", "ignore_above": 512}}},
        "event_id": {"type": "integer"},
        "channel": {"type": "keyword"},
        "process": {"type": "keyword"},
        "command": {"type": "text"},
        "message": {"type": "text"},
        "raw": {"type": "text", "index": False},
        "tags": {"type": "keyword"},
        "matched_rules": {"type": "keyword"},
        "geo": {
            "properties": {
                "country": {"type": "keyword"},
                "country_code": {"type": "keyword"},
                "city": {"type": "keyword"},
                "lat": {"type": "double"},
                "lon": {"type": "double"},
            }
        },
    }
}

# 告警索引 mapping，samples 不建索引仅用于展示
ALERT_MAPPING: dict[str, Any] = {
    "properties": {
        "rule_id": {"type": "keyword"},
        "rule_name": {"type": "keyword"},
        "severity": {"type": "keyword"},
        "status": {"type": "keyword"},
        "first_seen": {"type": "date"},
        "last_seen": {"type": "date"},
        "created_at": {"type": "date"},
        "updated_at": {"type": "date"},
        "count": {"type": "integer"},
        "group_key": {"type": "keyword"},
        "src_ip": {"type": "keyword"},
        "dst_ip": {"type": "keyword"},
        "host": {"type": "keyword"},
        "user": {"type": "keyword"},
        "description": {"type": "text"},
        "tags": {"type": "keyword"},
        "ack_comment": {"type": "text"},
        # 风险量化：float 便于范围过滤与排序，risk_level 用于聚合分布
        "risk_score": {"type": "float"},
        "risk_level": {"type": "keyword"},
        "asset_importance": {"type": "integer"},
        # 告警静默：boolean 便于 term 过滤（默认列表需要 must_not 排除静默告警）
        "silenced": {"type": "boolean"},
        "silence_id": {"type": "keyword"},
        "silence_reason": {"type": "text"},
        "samples": {"type": "object", "enabled": False},
        "geo": {
            "properties": {
                "country": {"type": "keyword"},
                "country_code": {"type": "keyword"},
                "city": {"type": "keyword"},
                "lat": {"type": "double"},
                "lon": {"type": "double"},
            }
        },
    }
}


def _stable_doc_id(index_name: str, doc: dict[str, Any]) -> str:
    """为日志文档生成确定性 _id，超时重试覆盖同一文档而不是重复写一条。"""
    existing = doc.get("id") or doc.get("_id")
    if existing not in (None, ""):
        return str(existing)
    seed: list[str] = [index_name]
    for key in ("event_id", "@timestamp", "timestamp", "host", "message"):
        value = doc.get(key)
        if value not in (None, ""):
            seed.append(f"{key}={value}")
    if len(seed) == 1:  # 没有任何可识别字段时退回整篇文档内容
        seed.append(json.dumps(doc, ensure_ascii=False, sort_keys=True, default=str))
    return hashlib.sha1("|".join(seed).encode("utf-8")).hexdigest()[:32]


def _doc_size(doc: dict[str, Any]) -> int:
    try:
        return len(json.dumps(doc, ensure_ascii=False, default=str).encode("utf-8")) + 64
    except (TypeError, ValueError):
        return len(str(doc)) + 64


def _bulk_action(index_name: str, doc: dict[str, Any]) -> dict[str, Any]:
    return {"index": {"_index": index_name, "_id": _stable_doc_id(index_name, doc)}}


class ESStorage:

    def __init__(self, url: str, prefix: str, retention_days: int = 30) -> None:
        self.url = url
        self.prefix = prefix
        self.retention_days = retention_days
        self.client = AsyncElasticsearch(hosts=[url], request_timeout=30, retry_on_timeout=True)


    async def ping(self) -> bool:
        try:
            return bool(await self.client.ping())
        except Exception:  # 网络异常时视为不可用
            return False

    async def close(self) -> None:
        await self.client.close()

    async def ensure_indices(self) -> None:
        await self.client.indices.put_index_template(
            name=f"{self.prefix}-logs-template",
            index_patterns=[f"{self.prefix}-logs-*"],
            template={"settings": self._index_settings(), "mappings": LOG_MAPPING},
        )
        if not await self.client.indices.exists(index=self.alert_index):
            await self.client.indices.create(
                index=self.alert_index,
                settings=self._index_settings(),
                mappings=ALERT_MAPPING,
            )
        logger.info("Elasticsearch 索引初始化完成")

    def _index_settings(self) -> dict[str, Any]:
        return {
            "number_of_shards": 1,
            "number_of_replicas": 0,
            "refresh_interval": "5s",
        }

    @property
    def alert_index(self) -> str:
        return f"{self.prefix}-alerts"

    @property
    def log_index_pattern(self) -> str:
        return f"{self.prefix}-logs-*"

    def log_index_for(self, ts: datetime | None = None) -> str:
        ts = ts or datetime.now(timezone.utc)
        return f"{self.prefix}-logs-{ts.strftime('%Y.%m.%d')}"

    @property
    def upload_index(self) -> str:
        return f"{self.prefix}-uploads"


    async def bulk_index_logs(self, docs: list[tuple[str, dict[str, Any]]]) -> int:
        if not docs:
            return 0
        total = len(docs)
        succeeded = 0
        failed = 0
        error_counts: dict[str, int] = {}
        pos = 0
        while pos < total:
            operations: list[dict[str, Any]] = []
            chunk_docs = 0
            chunk_bytes = 0
            while pos < total:
                index_name, doc = docs[pos]
                size = _doc_size(doc)
                if chunk_docs and (
                    chunk_docs >= BULK_CHUNK_DOCS or chunk_bytes + size > BULK_CHUNK_BYTES
                ):
                    break
                operations.append(_bulk_action(index_name, doc))
                operations.append(doc)
                chunk_docs += 1
                chunk_bytes += size
                pos += 1
            ok, errors = await self._bulk_chunk(operations)
            succeeded += ok
            for kind, count in errors.items():
                error_counts[kind] = error_counts.get(kind, 0) + count
                failed += count
        if failed:
            summary = ", ".join(
                f"{kind}×{count}"
                for kind, count in sorted(error_counts.items(), key=lambda kv: -kv[1])
            )
            logger.warning(
                "批量写入部分失败：成功 %s 条 / 失败 %s 条（共 %s 条），错误类型汇总: %s",
                succeeded,
                failed,
                total,
                summary,
            )
        return succeeded

    async def _bulk_chunk(
        self, operations: list[dict[str, Any]]
    ) -> tuple[int, dict[str, int]]:
        if not operations:
            return 0, {}
        resp = await self.client.bulk(operations=operations)
        items = resp.get("items") or []
        succeeded = 0
        errors: dict[str, int] = {}
        for item in items:
            result: dict[str, Any] = {}
            if isinstance(item, dict):
                for value in item.values():
                    if isinstance(value, dict):
                        result = value
                        break
            error = result.get("error")
            if error:
                kind = error.get("type") if isinstance(error, dict) else error
                kind = str(kind or "unknown")[:80]
                errors[kind] = errors.get(kind, 0) + 1
            else:
                succeeded += 1
        if not items:
            count = len(operations) // 2
            if resp.get("errors"):
                errors["unknown"] = count
            else:
                succeeded = count
        return succeeded, errors


    async def record_upload_batch(self, meta: dict[str, Any]) -> str:
        await self.client.index(
            index=self.upload_index,
            id=meta["batch_id"],
            document=meta,
            refresh="wait_for",
        )
        return meta["batch_id"]

    async def list_upload_batches(
        self, page: int = 1, size: int = 20, hostnames: list[str] | None = None
    ) -> dict[str, Any]:
        query: dict[str, Any] = {"match_all": {}}
        if hostnames is not None:
            query = {
                "terms": {
                    "host": list(hostnames) if hostnames else ["__no_visible_host__"]
                }
            }
        body: dict[str, Any] = {
            "query": query,
            "from": max(0, (page - 1) * size),
            "size": size,
            "sort": [{"created_at_epoch": {"order": "desc"}}],
            "track_total_hits": True,
        }
        resp = await self.client.search(index=self.upload_index, **body)
        items: list[dict[str, Any]] = []
        for hit in resp["hits"]["hits"]:
            item = {"batch_id": hit["_id"], **hit["_source"]}
            item["current"] = await self.count(
                self.log_index_pattern, {"term": {"batch_id": hit["_id"]}}
            )
            items.append(item)
        return {"total": resp["hits"]["total"]["value"], "items": items}

    async def delete_upload_batch(self, batch_id: str) -> int:
        resp = await self.client.delete_by_query(
            index=self.log_index_pattern,
            query={"term": {"batch_id": batch_id}},
            refresh=True,
            conflicts="proceed",
        )
        removed = int(resp.get("deleted", 0))
        try:
            await self.client.delete(index=self.upload_index, id=batch_id, refresh=True)
        except NotFoundError:
            pass
        return removed

    async def delete_log(self, doc_id: str) -> bool:
        try:
            await self.client.delete(index=self.log_index_pattern, id=doc_id, refresh=True)
            return True
        except NotFoundError:
            return False

    async def delete_logs(self, log_ids: list[str]) -> int:
        if not log_ids:
            return 0
        resp = await self.client.delete_by_query(
            index=self.log_index_pattern,
            query={"ids": {"values": log_ids}},
            refresh=True,
            conflicts="proceed",
        )
        return int(resp.get("deleted", 0))

    async def purge_logs(self) -> int:
        resp = await self.client.delete_by_query(
            index=self.log_index_pattern,
            query={"match_all": {}},
            refresh=True,
            conflicts="proceed",
        )
        removed = int(resp.get("deleted", 0))
        await self.client.delete_by_query(
            index=self.upload_index,
            query={"match_all": {}},
            refresh=True,
            conflicts="proceed",
        )
        return removed

    async def purge_alerts(self) -> int:
        if not await self.client.indices.exists(index=self.alert_index):
            return 0
        resp = await self.client.delete_by_query(
            index=self.alert_index,
            query={"match_all": {}},
            refresh=True,
            conflicts="proceed",
        )
        return int(resp.get("deleted", 0))

    async def index_alert(self, doc: dict[str, Any], alert_id: str | None = None) -> str:
        resp = await self.client.index(
            index=self.alert_index,
            id=alert_id,
            document=doc,
            refresh="wait_for",
        )
        return resp["_id"]

    async def update_alert(self, alert_id: str, doc: dict[str, Any]) -> bool:
        try:
            await self.client.update(
                index=self.alert_index, id=alert_id, doc=doc, refresh="wait_for"
            )
            return True
        except NotFoundError:
            return False

    async def increment_alert(
        self, alert_id: str, count: int, last_seen: datetime, sample: dict[str, Any] | None
    ) -> bool:
        script = {
            "source": (
                "ctx._source.count += params.c;"
                "ctx._source.last_seen = params.ls;"
                "ctx._source.updated_at = params.ls;"
                "if (params.sample != null) {"
                "  if (ctx._source.samples == null) { ctx._source.samples = []; }"
                "  if (ctx._source.samples.size() < 10) { ctx._source.samples.add(params.sample); }"
                "}"
            ),
            "lang": "painless",
            "params": {
                "c": count,
                "ls": last_seen.isoformat(),
                "sample": sample,
            },
        }
        try:
            await self.client.update(
                index=self.alert_index, id=alert_id, script=script, refresh="wait_for"
            )
            return True
        except NotFoundError:
            return False


    async def search(
        self,
        index: str,
        query: dict[str, Any] | None = None,
        sort: list[Any] | None = None,
        page: int = 1,
        size: int = 20,
        aggs: dict[str, Any] | None = None,
        source: list[str] | None = None,
    ) -> dict[str, Any]:
        """通用检索，返回原始 ES 响应；from+size 超过 MAX_FROM 时抛 ValueError（ES 默认上限 10000）。"""
        offset = max(0, (page - 1) * size)
        if offset + size > MAX_FROM:
            raise ValueError(
                f"分页过深（from + size = {offset + size} > {MAX_FROM}），请缩小时间范围或改用导出"
            )
        body: dict[str, Any] = {
            "query": query or {"match_all": {}},
            "from": offset,
            "size": size,
            "track_total_hits": True,
        }
        if sort:
            body["sort"] = sort
        if aggs:
            body["aggs"] = aggs
        if source:
            body["_source"] = source
        return await self.client.search(index=index, **body)

    async def count(self, index: str, query: dict[str, Any] | None = None) -> int:
        resp = await self.client.count(index=index, query=query or {"match_all": {}})
        return int(resp.get("count", 0))

    async def get_doc(self, index: str, doc_id: str) -> dict[str, Any] | None:
        try:
            resp = await self.client.get(index=index, id=doc_id)
            return {"id": resp["_id"], **resp["_source"]}
        except NotFoundError:
            return None

    async def update_by_query(self, index: str, query: dict[str, Any], script: dict[str, Any]) -> int:
        resp = await self.client.update_by_query(
            index=index, query=query, script=script, refresh=True, conflicts="proceed"
        )
        return int(resp.get("updated", 0))


    async def cleanup_old_indices(self) -> list[str]:
        if self.retention_days <= 0:
            return []
        indices = await self.client.indices.get(index=self.log_index_pattern, allow_no_indices=True)
        cutoff = datetime.now(timezone.utc).timestamp() - self.retention_days * 86400
        removed: list[str] = []
        for name in indices:
            suffix = name.rsplit("-", 1)[-1]
            try:
                ts = datetime.strptime(suffix, "%Y.%m.%d").replace(tzinfo=timezone.utc)
            except ValueError:
                continue
            if ts.timestamp() < cutoff:
                await self.client.indices.delete(index=name, ignore_unavailable=True)
                removed.append(name)
        if removed:
            logger.info("已清理过期索引: %s", ", ".join(removed))
        return removed
