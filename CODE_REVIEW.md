# Mini SIEM 代码审查报告

> 审查日期：2026-12-15
> 审查范围：`backend/app/` 全部 Python 模块 + `frontend/src/api/`
> 约 15,000+ 行

---

## 整改进度

| 章节 | 项目 | 状态 |
|------|------|------|
| 1 重复代码 | 1.1 `_resolve_local_tz` / 1.2 时间常量 / 1.3 后台任务骨架 / 1.4 `_merge_parsed` / 1.5 `_as_list` / 1.6 `_coerce_ports` | ✅ 已完成 |
| 2 函数过长 | 2.1 `_handle_hit` / 2.2 `SQLiteStorage` / 2.3 `process` / 2.4 `_convert_field` / 2.5 `parse_ssh` / 2.6 前端 `endpoints.ts` | ✅ 已完成 |
| 3 命名问题 | 3.1 重命名 / 3.2 字段名统一（核实后无需改列名，已补文档与回归测试） | ✅ 已完成 |
| 4 过度嵌套 | 4.1 `_translate_query` / 4.2 `_convert_field` | ✅ 已完成 |
| 5 公共逻辑 | 5.1 时间工具集 / 5.2 `safe_ip` / 5.3 `side_channel` / 5.4 常量统一 | ✅ 已完成 |
| 6 其他发现 | 6.1 前端 `endpoints.ts` 拆分 / 6.2 版本化数据库迁移 | ✅ 已完成 |

回归验证：后端 387 项单元测试全绿、`pyflakes` 0 警告、`tsc --noEmit` 0 错误。

### 变更清单

新增后端模块（6 个）：

| 文件 | 行数 | 用途 |
|------|------|------|
| `backend/app/utils/time.py` | 77 | 时间解析与时区工具（原散落 3 处） |
| `backend/app/utils/helpers.py` | 45 | `safe_ip` / `merge_parsed` / `coerce_ports` |
| `backend/app/utils/side_channel.py` | 37 | 旁路执行器：失败只记日志 |
| `backend/app/models/constants.py` | 81 | 严重度 / 日志等级映射（原散落 5 处） |
| `backend/app/storage/sqlite_schema.py` | 380 | 表结构、字段映射、版本化迁移 |
| `backend/app/storage/sqlite_query.py` | 416 | DSL→SQL 翻译器（策略字典派发） |

新增前端模块（13 个）：`api/` 下按业务域拆出的 12 个模块
（`stats` / `alerts` / `logs` / `rules` / `auth` / `admin` / `assets` / `tickets` /
`correlation` / `intel` / `ops` / `notify`）加 `helpers.ts`，替代原 1188 行的单文件
`endpoints.ts`（现为 barrel re-export，既有 import 路径不变）。

主要改动文件：`engine/pipeline.py`（拆分 `process` / `_handle_hit`，重命名封禁入口）、
`engine/sigma.py`（修饰符处理链）、`normalize/parsers.py`（SSH 匹配器链）、
`storage/sqlite_client.py`（798 行 → 门面层）、`frontend/src/api/endpoints.ts`（改为 barrel）。

合计：**17 个文件修改，+751 / −2334 行**（净减 1583 行），另新增 6 个后端模块。

---

## 目录

1. [重复代码](#1-重复代码)
2. [函数过长](#2-函数过长)
3. [命名问题](#3-命名问题)
4. [过度嵌套](#4-过度嵌套)
5. [可提取的公共逻辑](#5-可提取的公共逻辑)
6. [其他发现](#6-其他发现)
7. [改进优先级总表](#7-改进优先级总表)

---

## 1. 重复代码

### 1.1 `_resolve_local_tz()` 在两处重复

| 文件 | 行号 |
|------|------|
| `backend/app/engine/matcher.py` | L18-L27 |
| `backend/app/normalize/parsers.py` | L21-L26 |

两处逻辑几乎相同：`ZoneInfo(settings.local_timezone)` → 失败退到 `timezone(timedelta(hours=8))`。

**方案**：提取到公共模块（如 `app/utils/time.py`），两处 import 同一函数。

---

### 1.2 `UNIT_SECONDS` / `INTERVAL_RE` 在两处重复

| 文件 | 行号 |
|------|------|
| `backend/app/storage/sqlite_client.py` | L25-L26 |
| `backend/app/api/utils.py` | L14-L15 |

时间单位秒数映射、时间格式正则各写了一遍。

**方案**：合并到 `app/utils/time.py`，由 `parse_time()` 和 `_parse_interval()` 共用。

---

### 1.3 后台任务调度骨架三连复制 ⚠️ 重点

| 函数 | 文件 | 行号 |
|------|------|------|
| `_schedule_ban` | `backend/app/engine/pipeline.py` | L368-L382 |
| `_schedule_notify` | `backend/app/engine/pipeline.py` | L384-L398 |
| `_schedule_respond` | `backend/app/engine/pipeline.py` | L400-L422 |

三个函数骨架完全一致，唯一差异是 `runner()` 里的调用对象和方法。

**方案**：提取一个通用 `_schedule_background()` 方法，三个函数改为一行调用：

```python
def _schedule_background(self, coro_func, *args, **kwargs):
    async def runner():
        try:
            await coro_func(*args, **kwargs)
        except Exception as exc:
            logger.warning("后台任务异常：%s", exc)
    task = asyncio.create_task(runner())
    self._firewall_tasks.add(task)
    task.add_done_callback(self._firewall_tasks.discard)
```

---

### 1.4 `build_event()` 中字典合并模式重复 6 次

`backend/app/normalize/parsers.py` L731-L747，每个 `source_type` 分支都在做：

```python
parsed = {**some_parsed, **{k: v for k, v in parsed.items() if v not in (None, "")}}
```

**方案**：提取函数 `_merge_parsed(base: dict, override: dict) -> dict`。

---

### 1.5 `_as_list()` 同名不同义

| 文件 | 行号 | 语义 |
|------|------|------|
| `backend/app/storage/sqlite_client.py` | L224 | `dict → [dict]`, `list → filter`, 其它 `→ []` |
| `backend/app/engine/sigma.py` | L175 | `list → 原样`，非 list `→ [value]` |

**方案**：重命名其中一个，例如 sqlite 版本改叫 `_normalize_bool_clause()`。

---

### 1.6 端口类型转换重复

`parse_cef()` (L556)、`parse_leef()` (L594)、`parse_firewall()` (L658) 三个解析器都在做：

```python
for port_key in ("src_port", "dst_port"):
    if fields.get(port_key):
        try:
            fields[port_key] = int(fields[port_key])
        except (TypeError, ValueError):
            fields.pop(port_key, None)
```

**方案**：提取为 `_coerce_ports(fields: dict, *port_keys: str) -> None`。

---

## 2. 函数过长

### 2.1 `_handle_hit()` — pipeline.py L227-L366（~130 行）⚠️ 最需拆分

当前该函数同时承担了 12 项职责：

1. 源 IP 回退（提取正则分组）
2. 抑制判定（白名单/内网/等级）
3. 冷却窗口检查
4. 阈值计数与滑动窗口管理
5. 首次出现检测
6. 描述文案构造
7. 字段回退（dst_ip / user）
8. 告警创建或合并
9. 静默判定与打标
10. 风险评分读取
11. 自动封禁调度
12. 通知与响应编排

**方案**：拆为 3 个独立方法：

- `_resolve_hit_fields(hit) -> ResolvedFields` — 只做字段提取与回退
- `_check_hit_thresholds(hit) -> bool` — 抑制、冷却、阈值、首次出现
- `_handle_post_alert(alert_id, is_new, context) -> None` — 静默/封禁/通知/编排

---

### 2.2 `SQLiteStorage` 类 — sqlite_client.py（~700 行业务逻辑）

作为整个项目的核心存储层，类包含了查询翻译、写入、迁移、聚合等所有逻辑。

**方案**：按职责拆分为：

- `SQLiteStorage`（对外接口层，保持现有签名）
- `_QueryTranslator`（DSL → SQL 翻译器）
- `_SchemaManager`（建表/迁移/索引管理）

---

## 3. 命名问题

### 3.1 建议重命名

| 当前名称 | 文件 | 问题 | 建议名称 |
|---------|------|------|---------|
| `_table(index)` | sqlite_client.py L507 | 看起来像返回 table 对象 | `_table_name(index)` |
| `_call(func)` | sqlite_client.py L498 | 太泛化 | `_run_in_thread(func)` |
| `handle_alert()` | firewall.py L900 | 与 `_handle_hit` 混淆 | `auto_ban_on_alert()` |

### 3.2 字段名不一致

- SQLite 存储用户名为 `user_name`，ES mapping 用 `user`
- 时间字段 `@timestamp` / `timestamp` / `created_at` / `create_at` 混用

**方案**：统一模型层的字段名，映射只在存储层做（当前已经通过 `FIELD_MAP` 和 `_row_to_log` 做了大部分，检查是否有遗漏）。

---

## 4. 过度嵌套

### 4.1 `_translate_query()` — sqlite_client.py L214-L314

通过一连串 `if "bool" in query` → `elif "term" in query` → `elif "terms" in query` → ... 分发，嵌套深达 3-4 层。

**方案**：改为 **策略字典** 分发：

```python
_QUERY_TRANSLATORS = {
    "bool": "_translate_bool",
    "term": "_translate_term",
    "terms": "_translate_terms",
    "range": "_translate_range",
    ...
}

def _translate_query(query):
    for key, method_name in _QUERY_TRANSLATORS.items():
        if key in query:
            return getattr(self, method_name)(query[key])
    return "1=1", []
```

---

### 4.2 `_convert_field()` — sigma.py L212-L322

修改符处理的分支逻辑嵌套较深（`if "re" in mods` → `elif "startswith"` → `elif "endswith"` → ...）。

**方案**：将每个修饰符的处理逻辑提取为独立函数：

```python
_MODIFIER_HANDLERS = {
    "re": "_apply_regex",
    "startswith": "_apply_startswith",
    "endswith": "_apply_endswith",
    "base64": "_apply_base64",
    "contains": "_apply_contains",
    ...
}
```

---

## 5. 可提取的公共逻辑

### 5.1 时间处理工具集

时间处理散落在 3 个文件中：

| 函数 | 文件 |
|------|------|
| `parse_ts()` | parsers.py L120 |
| `parse_time()` | api/utils.py L18 |
| `_parse_interval()` | sqlite_client.py L177 |
| `_to_epoch()` | sqlite_client.py L155 |
| `_resolve_local_tz()` | matcher.py + parsers.py |

**方案**：统建 `backend/app/utils/time.py`，集中所有时间相关工具。

---

### 5.2 IP 安全清理

以下模式在 parsers.py 中出现超过 10 次：

```python
if value and not is_valid_ip(value):
    value = None
```

**方案**：提取为 `safe_ip(value: Any) -> str | None`。

---

### 5.3 "不影响主流程" 错误处理

大量旁路操作（封禁、通知、研判）使用相同模式：

```python
try:
    await side_effect()
except Exception as exc:
    logger.warning("xxx 失败：%s", exc)
```

**方案**：提供一个上下文管理器：

```python
from contextlib import contextmanager

@contextmanager
def side_channel(description: str):
    try:
        yield
    except Exception as exc:
        logger.warning("%s 失败：%s", description, exc)
```

---

### 5.4 Level / Severity 映射常量分散

```
parsers.py:   LEVEL_NUM_MAP / WINDOWS_LEVEL_MAP / NGINX_LEVEL_MAP / LEVEL_BY_DEVICE_SEVERITY
sigma.py:     SIGMA_LEVEL_MAP
aggregator.py: SEVERITY_ORDER
risk.py:       DEFAULT_SEVERITY_WEIGHTS / RISK_LEVEL_THRESHOLDS
firewall.py:   SEVERITY_CHOICES（via aggregator import）
```

**方案**：集中到 `app/models/constants.py`，各模块 import 即可。

---

## 6. 其他发现

### 6.1 前端 `endpoints.ts`（1158 行）

所有 API 调用封装在一个文件里。

**方案**：按业务域拆分为 `api/logs.ts`、`api/alerts.ts`、`api/assets.ts`、`api/rules.ts`、`api/admin.ts` 等。

### 6.2 数据库迁移方式

`sqlite_client.py` 用 `PRAGMA table_info` + 逐列 `ALTER TABLE ADD COLUMN`，每加一个版本就追一段 `if "xxx" not in alert_columns`。

**方案**：改为版本号驱动的迁移系统：

```python
_MIGRATIONS = [
    ("risk_score REAL DEFAULT 0", "idx_alerts_risk"),
    ("silenced INTEGER DEFAULT 0", "idx_alerts_silenced"),
    ...
]
```

---

## 7. 改进优先级总表

| 优先级 | 编号 | 改进项 | 文件 | 预计收益 |
|--------|------|--------|------|---------|
| 🔴 P0 | 1.3 | 提取后台任务调度骨架 | `pipeline.py` | 消除 50+ 行重复 |
| 🔴 P0 | 2.1 | 拆分 `_handle_hit()` | `pipeline.py` | 可读性/可测试性大幅提升 |
| 🟡 P1 | 1.1 | 提取 `_resolve_local_tz()` | `matcher.py` + `parsers.py` | 消除重复 |
| 🟡 P1 | 1.2 | 统建时间工具集 (5.1) | 3 个文件 | 消除分散定义 |
| 🟡 P1 | 1.4 | 提取 `_merge_parsed()` | `parsers.py` | 减少 6 处复制粘贴 |
| 🟡 P1 | 5.2 | 提取 `safe_ip()` | `parsers.py` + 其它 | 减少 10+ 处复制 |
| 🟡 P1 | 4.1 | 策略字典重构查询翻译 | `sqlite_client.py` | 降低嵌套，易扩展 |
| 🟢 P2 | 1.5 | 重命名 `_as_list()` | `sqlite_client.py` + `sigma.py` | 消除同名不同义 |
| 🟢 P2 | 1.6 | 提取 `_coerce_ports()` | `parsers.py` | 减少 3 处复制 |
| 🟢 P2 | 5.4 | 统一 Level/Severity 常量 | 多个文件 | 减少魔术字符串 |
| 🟢 P2 | 6.1 | 拆分前端 `endpoints.ts` | `endpoints.ts` | 改善前端组织 |
| 🟢 P2 | 6.2 | 版本号驱动数据库迁移 | `sqlite_client.py` | 迁移代码更清晰 |
| 🔵 P3 | 3.1 | 重命名混淆的函数 | 多处 | 提高可读性 |
| 🔵 P3 | 2.2 | 拆分 `SQLiteStorage` 类 | `sqlite_client.py` | 职责更单一 |
| 🔵 P3 | 4.2 | 修饰符处理链重构 | `sigma.py` | 降低嵌套 |
| 🔵 P3 | 5.3 | `side_channel` 上下文管理器 | 多处 | 减少样板 try/except |

---

> **总体评价**：项目代码质量在水准之上——注释详尽、错误处理周全、安全约束到位（SSRF 防护、ReDoS 防护、命令注入防护）。上述建议聚焦于减少重复和降低函数复杂度，不改动架构和对外接口。
