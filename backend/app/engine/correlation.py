"""关联分析与溯源：把孤立的告警串成攻击链，还原攻击路径。

三个层次：

1. **关联（correlate）**：以 ``src_ip`` 为实体，把时间窗内命中的多条不同规则按顺序
   串成「攻击链」。单条扫描器告警只是噪音，而「探测 → 注入 → 命令执行」才是攻击。
2. **溯源（trace）**：从攻击链反推攻击路径——源 IP 打到了哪些资产、按什么顺序、
   用了哪些手法；以及哪些内网资产可能已经失陷。
3. **影响范围（impact）**：给定一个源 IP 或资产，列出所有被波及的资产与告警。

全部基于现有的告警数据计算，不引入新的存储（告警里已经有 host / src_ip /
rule_id / 时间 / 风险分，足够还原大部分攻击路径）。
"""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any

logger = logging.getLogger(__name__)

# 攻击阶段：按规则标签/名称推断，用于判断攻击链的推进程度
# 顺序即「攻击推进深度」，越靠后越危险。
# 注意：关键词要「具体优先于泛化」——比如「命令注入」必须判成 execution 而不是
# exploit（都含「注入」），「远程桌面登录」必须判成 lateral 而不是 credential（都含「登录」）。
ATTACK_STAGES: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("recon", "探测扫描", ("扫描器", "目录扫描", "scan", "扫描", "探测", "枚举", "scanner")),
    (
        "execution",
        "命令执行",
        ("命令注入", "命令执行", "command", "code-exec", "exec", "powershell", "webshell", "命令"),
    ),
    (
        "lateral",
        "横向移动",
        ("横向", "lateral", "远程桌面", "rdp", "4624", "4648", "远程登录", "psexec", "smb"),
    ),
    (
        "persistence",
        "持久化",
        ("持久化", "persistence", "安装系统服务", "service", "后门", "自启", "计划任务"),
    ),
    ("impact", "影响破坏", ("日志被清空", "1102", "clear", "ransom", "勒索", "破坏", "清空", "impact")),
    (
        "credential",
        "凭据攻击",
        ("brute", "爆破", "暴力", "password", "failed logon", "登录失败", "登录", "logon", "credential"),
    ),
    ("exploit", "漏洞利用", ("注入", "injection", "traversal", "穿越", "xss", "利用", "漏洞")),
)


def _match_stage(text: str) -> tuple[str, str]:
    """按关键词匹配阶段；关键词按长度降序尝试，避免被短词抢先命中。"""
    candidates: list[tuple[int, str, str]] = []
    for key, label, keywords in ATTACK_STAGES:
        for word in keywords:
            if word.lower() in text:
                candidates.append((len(word), key, label))
    if not candidates:
        return "other", "其他"
    # 命中的关键词越长越具体，优先级越高；同长度时按 ATTACK_STAGES 的声明顺序
    order = {key: index for index, (key, _label, _keywords) in enumerate(ATTACK_STAGES)}
    candidates.sort(key=lambda item: (-item[0], order[item[1]]))
    _length, key, label = candidates[0]
    return key, label

# 阶段推进的最小间隔：超出该时长的告警不视为同一次攻击（默认 2 小时）
DEFAULT_CORRELATION_WINDOW_MINUTES = 120
# 一个攻击链最多吸收的告警数，防止长期攻击把链条拉得无限长
MAX_CHAIN_ALERTS = 200
# 单次查询最多扫描的告警数（关联是内存计算，太多会拖慢接口）
MAX_SCAN_ALERTS = 2000

# 失陷判定：同一内网资产在窗口内命中这些阶段中的高危规则，即视为疑似失陷
COMPROMISE_STAGES = {"execution", "lateral", "persistence", "impact"}


def classify_stage(rule_name: str | None, tags: list[str] | None = None) -> tuple[str, str]:
    """把一条告警归类到攻击阶段，返回 (阶段键, 中文名)。"""
    text = f"{rule_name or ''} {' '.join(tags or [])}".lower()
    return _match_stage(text)


# 攻击推进深度（攻击链上越靠后越接近「得手」）
_STAGE_ORDER = ("recon", "exploit", "credential", "execution", "lateral", "persistence", "impact")


def stage_depth(stage_key: str) -> int:
    """攻击阶段在链条中的推进深度（越大代表越接近得手）。"""
    try:
        return _STAGE_ORDER.index(stage_key) + 1
    except ValueError:
        return 0


def stage_labels(stages: list[str]) -> list[str]:
    """把阶段键转成中文名，并按攻击推进顺序输出。"""
    labels = {key: label for key, label, _keywords in ATTACK_STAGES}
    return [labels[key] for key in _STAGE_ORDER if key in stages and key in labels]


def _parse_time(value: Any) -> datetime | None:
    """解析告警里的时间字符串，失败返回 None。"""
    if not value:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    try:
        moment = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _alert_view(alert: dict[str, Any]) -> dict[str, Any]:
    """把告警文档裁剪成攻击链需要的字段。"""
    rule_name = alert.get("rule_name")
    stage_key, stage_label = classify_stage(rule_name, alert.get("tags"))
    return {
        "id": alert.get("id") or alert.get("_id"),
        "rule_id": alert.get("rule_id"),
        "rule_name": rule_name,
        "stage": stage_key,
        "stage_label": stage_label,
        "severity": alert.get("severity"),
        "risk_score": float(alert.get("risk_score") or 0.0),
        "host": alert.get("host"),
        "src_ip": alert.get("src_ip"),
        "user": alert.get("user"),
        "count": int(alert.get("count") or 1),
        "first_seen": alert.get("first_seen"),
        "last_seen": alert.get("last_seen"),
        "moment": _parse_time(alert.get("first_seen") or alert.get("last_seen")),
    }


def build_chains(
    alerts: list[dict[str, Any]],
    window_minutes: int = DEFAULT_CORRELATION_WINDOW_MINUTES,
    max_chain: int = MAX_CHAIN_ALERTS,
    include_single: bool = False,
) -> list[dict[str, Any]]:
    """以源 IP 为实体，把时间窗内的告警串成攻击链。

    规则：
    - 同一 ``src_ip`` 的告警按首次发生时间排序；
    - 若相邻两条告警的时间间隔超过窗口，则切分成不同的链（同一次攻击不应跨度过长）；
    - 链内按阶段推进深度计算「攻击进度」，并给出建议优先级。

    ``include_single=False``（默认）时过滤掉只有一条规则的链——单条告警本身已经在
    告警列表里，没必要再当成「攻击链」重复展示；详情页传 True 以展示单规则源。
    """
    window = timedelta(minutes=max(1, window_minutes))
    by_source: dict[str, list[dict[str, Any]]] = {}
    for alert in alerts:
        view = _alert_view(alert)
        if not view["moment"]:
            continue
        by_source.setdefault(view["src_ip"] or "unknown", []).append(view)

    chains: list[dict[str, Any]] = []
    for src_ip, items in by_source.items():
        items.sort(key=lambda item: item["moment"])
        current: list[dict[str, Any]] = []
        for item in items:
            if current and (item["moment"] - current[-1]["moment"]) > window:
                chains.append(_summarize(current, src_ip, window_minutes))
                current = []
            current.append(item)
        if current:
            chains.append(_summarize(current, src_ip, window_minutes))

    # 只有一条规则的链不算「攻击链」：单条告警本身已经在告警列表里了
    if not include_single:
        chains = [chain for chain in chains if chain["rule_count"] >= 2]
    chains.sort(key=lambda chain: (chain["depth"], chain["total_risk"]), reverse=True)
    return [chain for chain in chains if chain["alerts"]][:max_chain]


def _summarize(items: list[dict[str, Any]], src_ip: str, window_minutes: int) -> dict[str, Any]:
    """汇总一条攻击链：阶段序列、涉及资产、总风险。"""
    stages: list[str] = []
    for item in items:
        if not stages or stages[-1] != item["stage"]:
            stages.append(item["stage"])
    stages = [stage for stage in stages if stage != "other"]
    depth = max((stage_depth(stage) for stage in stages), default=0)
    hosts = sorted({item["host"] for item in items if item["host"]})
    rules = sorted({item["rule_name"] for item in items if item["rule_name"]})
    # 端点：链内最早与最晚时刻
    start, end = items[0]["moment"], items[-1]["moment"]
    return {
        "src_ip": src_ip,
        "stages": stages,
        "stage_labels": stage_labels(stages),
        "depth": depth,
        "hosts": hosts,
        "rules": rules,
        "rule_count": len(rules),
        "alert_count": len(items),
        "total_risk": round(sum(item["risk_score"] for item in items), 2),
        "start": start.isoformat(),
        "end": end.isoformat(),
        "duration_minutes": int((end - start).total_seconds() // 60),
        "window_minutes": window_minutes,
        # 攻击推进到「执行/横向/持久化/影响」阶段，基本可以认定对方已经得手
        "advanced": bool(set(stages) & COMPROMISE_STAGES),
        "alerts": items,
    }


def trace_path(chain: dict[str, Any]) -> dict[str, Any]:
    """把攻击链转换为「攻击路径」：按时间顺序列出每一步打到了哪台资产。"""
    steps = []
    for index, item in enumerate(chain["alerts"], start=1):
        steps.append(
            {
                "step": index,
                "time": item["moment"].isoformat() if item["moment"] else None,
                "host": item["host"],
                "rule_name": item["rule_name"],
                "stage": item["stage"],
                "stage_label": item["stage_label"],
                "severity": item["severity"],
                "risk_score": item["risk_score"],
                "count": item["count"],
            }
        )
    # 每台资产第一次被打到的时间，用于还原「先打谁、后打谁」
    host_order: list[dict[str, Any]] = []
    seen: set[str] = set()
    for step in steps:
        host = step["host"]
        if host and host not in seen:
            seen.add(host)
            host_order.append(
                {"host": host, "first_time": step["time"], "first_rule": step["rule_name"]}
            )
    return {
        "src_ip": chain["src_ip"],
        "steps": steps,
        "host_sequence": host_order,
        "advanced": chain["advanced"],
        "depth": chain["depth"],
        "total_risk": chain["total_risk"],
    }


def detect_compromised(chain: dict[str, Any]) -> list[dict[str, Any]]:
    """判定链内哪些资产疑似已经失陷。

    判据：该资产上出现了「命令执行 / 横向移动 / 持久化 / 影响破坏」阶段的告警，
    或该资产命中过 critical 等级规则。只是一个信号，不替代人工确认。
    """
    suspects: dict[str, dict[str, Any]] = {}
    for item in chain["alerts"]:
        host = item["host"]
        if not host:
            continue
        reason = None
        if item["stage"] in COMPROMISE_STAGES:
            reason = f"命中「{item['stage_label']}」阶段告警：{item['rule_name']}"
        elif item["severity"] == "critical":
            reason = f"命中严重等级告警：{item['rule_name']}"
        if not reason:
            continue
        entry = suspects.setdefault(
            host, {"host": host, "reasons": [], "risk": 0.0, "first_time": item["moment"]}
        )
        if reason not in entry["reasons"]:
            entry["reasons"].append(reason)
        entry["risk"] = round(entry["risk"] + item["risk_score"], 2)
        if item["moment"] and (not entry["first_time"] or item["moment"] < entry["first_time"]):
            entry["first_time"] = item["moment"]

    result = []
    for entry in suspects.values():
        entry["first_time"] = (
            entry["first_time"].isoformat() if isinstance(entry["first_time"], datetime) else None
        )
        result.append(entry)
    result.sort(key=lambda item: item["risk"], reverse=True)
    return result


def impact_of(chain: dict[str, Any]) -> dict[str, Any]:
    """影响范围：这条攻击链波及的资产、涉及的规则与阶段。"""
    hosts = chain["hosts"]
    severe = [
        item
        for item in chain["alerts"]
        if item["severity"] in ("critical", "high")
    ]
    return {
        "src_ip": chain["src_ip"],
        "affected_hosts": hosts,
        "affected_count": len(hosts),
        "rules": chain["rules"],
        "stages": chain["stages"],
        "stage_labels": chain["stage_labels"],
        "high_risk_alerts": len(severe),
        "total_risk": chain["total_risk"],
        "advanced": chain["advanced"],
    }