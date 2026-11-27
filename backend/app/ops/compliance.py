"""配置合规检查：基于已采集的日志推断主机配置是否符合安全基线。

为什么从日志推断而不是重新扫描主机：

1. 本项目定位是「日志分析平台」，不强求在被监控主机上装额外探针；
2. 很多基线项本来就能从日志里看出来（是否允许 root 远程登录、SSH 是否靠密码
   认证、是否有账号被加进管理员组、审计日志是否被清空……）；
3. 用户没有做相应的采集时，该项结论为 ``unknown``——明确标出「不知道」，
   而不是假装通过。

每条基线项都是一个纯函数，输入是「该主机近期日志的聚合特征」，输出 pass/fail/unknown。
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

logger = logging.getLogger(__name__)


@dataclass
class BaselineItem:
    """一条基线检查项。"""

    item_id: str
    title: str
    description: str
    # 判定函数：入参是该主机的日志特征，返回 (状态, 说明)
    evaluator: Callable[[dict[str, Any]], tuple[str, str]]


@dataclass
class Baseline:
    """一组基线（如 CIS-Linux / Windows 安全基线）。"""

    key: str
    name: str
    items: list[BaselineItem] = field(default_factory=list)


def _unknown(reason: str) -> tuple[str, str]:
    """无法判断时统一返回 unknown，并说明原因。"""
    return "unknown", reason


# ---------------- 判定函数 ----------------
# 入参 features 是某主机近期日志的统计特征，字段见 _collect_features 的文档


def check_root_remote_login(features: dict[str, Any]) -> tuple[str, str]:
    """基线：禁止 root 账号远程登录。"""
    if not features.get("has_ssh"):
        return _unknown("该主机没有 SSH 登录日志，无法判断")
    if features.get("root_login_success", 0) > 0:
        count = features["root_login_success"]
        return "fail", f"检测到 {count} 次 root 远程登录成功"
    return "pass", "未检测到 root 远程登录成功"


def check_password_auth(features: dict[str, Any]) -> tuple[str, str]:
    """基线：SSH 应使用密钥认证，避免密码暴破风险。"""
    if not features.get("has_ssh"):
        return _unknown("该主机没有 SSH 登录日志，无法判断")
    failed = features.get("ssh_failed", 0)
    if failed >= 50:
        return "fail", f"检测到 {failed} 次 SSH 密码认证失败，疑似已暴露密码认证入口"
    return "pass", f"SSH 失败登录 {failed} 次，处于可接受范围"


def check_failed_login_volume(features: dict[str, Any]) -> tuple[str, str]:
    """基线：失败登录次数异常时应引起关注。"""
    total = features.get("failed_login", 0)
    if not features.get("has_auth_log"):
        return _unknown("该主机没有认证日志，无法判断")
    if total >= 100:
        return "fail", f"失败登录 {total} 次，存在被暴力破解的风险"
    if total >= 20:
        return "unknown", f"失败登录 {total} 次，建议人工复核"
    return "pass", f"失败登录 {total} 次，处于正常范围"


def check_privilege_escalation(features: dict[str, Any]) -> tuple[str, str]:
    """基线：不应出现大量 sudo 提权失败。"""
    sudo_failed = features.get("sudo_failed", 0)
    if not features.get("has_linux"):
        return _unknown("该主机没有 sudo 日志，无法判断")
    if sudo_failed >= 10:
        return "fail", f"sudo 提权失败 {sudo_failed} 次，疑似权限提升攻击"
    return "pass", f"sudo 提权失败 {sudo_failed} 次"


def check_new_accounts(features: dict[str, Any]) -> tuple[str, str]:
    """基线：账号变更应可追溯，出现新建账号需确认。"""
    created = features.get("account_created", 0)
    if not features.get("has_auth_log"):
        return _unknown("该主机没有账号变更日志，无法判断")
    if created > 0:
        return "unknown", f"检测到 {created} 次账号新建事件，需确认是否为授权变更"
    return "pass", "未检测到不可追溯的账号新建事件"


def check_admin_group(features: dict[str, Any]) -> tuple[str, str]:
    """基线：管理员组增员属于高危变更。"""
    added = features.get("admin_group_added", 0)
    if not features.get("has_windows"):
        return _unknown("该主机没有 Windows 安全日志，无法判断")
    if added > 0:
        return "fail", f"管理员组成员被添加 {added} 次，需立即核查"
    return "pass", "未检测到管理员组变更"


def check_audit_log_cleared(features: dict[str, Any]) -> tuple[str, str]:
    """基线：安全日志不应被清空。"""
    if not features.get("has_windows"):
        return _unknown("该主机没有 Windows 安全日志，无法判断")
    if features.get("log_cleared", 0) > 0:
        return "fail", "检测到安全日志被清空（事件 1102），属于严重违规"
    return "pass", "安全日志未被清空"


def check_webshell_activity(features: dict[str, Any]) -> tuple[str, str]:
    """基线：Web 服务器不应出现 WebShell 特征访问。"""
    if not features.get("has_web"):
        return _unknown("该主机没有 Web 访问日志，无法判断")
    if features.get("webshell_hits", 0) > 0:
        return f"fail", f"命中 WebShell 特征 {features['webshell_hits']} 次"
    return "pass", "未命中 WebShell 特征"


def check_scan_exposure(features: dict[str, Any]) -> tuple[str, str]:
    """基线：暴露在公网的服务不应被大规模扫描而未做防护。"""
    if not features.get("has_web"):
        return _unknown("该主机没有 Web 访问日志，无法判断")
    scans = features.get("scan_hits", 0)
    if scans >= 3:
        return "fail", f"检测到 {scans} 次目录扫描告警，建议接入 WAF 或限制暴露面"
    return "pass", f"目录扫描告警 {scans} 次"


# ---------------- 基线定义 ----------------

BASELINES: tuple[Baseline, ...] = (
    Baseline(
        key="linux-basic",
        name="Linux 主机安全基线",
        items=[
            BaselineItem(
                "linux-root-login",
                "禁止 root 远程登录",
                "通过 SSH 日志判断是否存在 root 直接远程登录",
                check_root_remote_login,
            ),
            BaselineItem(
                "linux-ssh-password",
                "SSH 关闭密码认证",
                "失败登录次数反映密码认证入口是否暴露",
                check_password_auth,
            ),
            BaselineItem(
                "linux-failed-login",
                "失败登录次数受控",
                "失败登录过多说明存在暴破风险",
                check_failed_login_volume,
            ),
            BaselineItem(
                "linux-sudo",
                "提权操作受控",
                "sudo 失败过多说明存在权限提升尝试",
                check_privilege_escalation,
            ),
            BaselineItem(
                "linux-account",
                "账号变更可追溯",
                "新建账号必须有审批记录",
                check_new_accounts,
            ),
        ],
    ),
    Baseline(
        key="windows-basic",
        name="Windows 主机安全基线",
        items=[
            BaselineItem(
                "win-admin-group",
                "管理员组成员受控",
                "管理员组增员是常见提权手法",
                check_admin_group,
            ),
            BaselineItem(
                "win-audit-log",
                "安全审计日志完整",
                "日志被清空往往意味着攻击者已在清除痕迹",
                check_audit_log_cleared,
            ),
            BaselineItem(
                "win-failed-login",
                "失败登录次数受控",
                "失败登录过多说明存在暴破风险",
                check_failed_login_volume,
            ),
            BaselineItem(
                "win-account",
                "账号变更可追溯",
                "新建账号必须有审批记录",
                check_new_accounts,
            ),
        ],
    ),
    Baseline(
        key="web-basic",
        name="Web 服务安全基线",
        items=[
            BaselineItem(
                "web-webshell",
                "无 WebShell 特征",
                "命中 WebShell 特征意味着服务器可能已被控制",
                check_webshell_activity,
            ),
            BaselineItem(
                "web-scan",
                "目录扫描已防护",
                "被大规模扫描说明暴露面管理不足",
                check_scan_exposure,
            ),
        ],
    ),
)


def baseline_by_key(key: str) -> Baseline | None:
    """按 key 取基线。"""
    for baseline in BASELINES:
        if baseline.key == key:
            return baseline
    return None


async def run_baselines(
    features_by_host: dict[str, dict[str, Any]], baseline_key: str | None = None
) -> list[dict[str, Any]]:
    """对每台主机跑一遍基线，返回检查结果列表。

    ``baseline_key`` 为空表示跑全部基线；不匹配主机类型的基线项会得到 unknown。
    """
    targets = [baseline_by_key(baseline_key)] if baseline_key else list(BASELINES)
    results: list[dict[str, Any]] = []
    for baseline in targets:
        if baseline is None:
            continue
        for item in baseline.items:
            for hostname, features in features_by_host.items():
                try:
                    status, detail = item.evaluator(features)
                except Exception as exc:  # noqa: BLE001 - 单个基线项异常不应中断整次检查
                    logger.warning("基线项 %s 检查失败：%s", item.item_id, exc)
                    status, detail = "unknown", f"检查异常：{exc}"
                results.append(
                    {
                        "baseline": baseline.key,
                        "item_id": item.item_id,
                        "title": item.title,
                        "hostname": hostname,
                        "status": status,
                        "detail": detail,
                    }
                )
    return results


async def collect_features(
    search: Callable[..., Awaitable[dict[str, Any]]], alert_index: str, hours: int
) -> dict[str, dict[str, Any]]:
    """从告警数据聚合出每台主机的日志特征，供基线判定使用。

    直接复用告警而不是原始日志：告警已经做过规则匹配，``matched_rules`` / ``rule_name``
    里就有「root 登录」「WebShell」这些语义，比重新扫日志快得多也准得多。
    """
    from datetime import datetime, timedelta, timezone

    start = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
    resp = await search(
        index=alert_index,
        query={"range": {"last_seen": {"gte": start}}},
        size=0,
        aggs={
            "by_host": {
                "terms": {"field": "host", "size": 200},
                "aggs": {"rules": {"terms": {"field": "rule_name", "size": 50}}},
            }
        },
    )
    features: dict[str, dict[str, Any]] = {}
    for bucket in resp.get("aggregations", {}).get("by_host", {}).get("buckets", []):
        host = str(bucket["key"] or "unknown")
        rule_counts = {
            str(item["key"]): int(item["doc_count"])
            for item in bucket.get("rules", {}).get("buckets", [])
        }
        feats: dict[str, Any] = {
            "host": host,
            "has_ssh": False,
            "has_linux": False,
            "has_windows": False,
            "has_web": False,
            "has_auth_log": bool(rule_counts),
            "root_login_success": 0,
            "ssh_failed": 0,
            "failed_login": 0,
            "sudo_failed": 0,
            "account_created": 0,
            "admin_group_added": 0,
            "log_cleared": 0,
            "webshell_hits": 0,
            "scan_hits": 0,
        }
        for rule, count in rule_counts.items():
            lowered = rule.lower()
            if "root" in lowered and "登录" in rule:
                feats["root_login_success"] += count
            if "爆破" in rule or "brute" in lowered:
                feats["failed_login"] += count
                if "ssh" in lowered:
                    feats["ssh_failed"] += count
                    feats["has_ssh"] = True
            if "登录" in rule and ("爆破" in rule or "锁定" in rule):
                feats["failed_login"] += count
            if "sudo" in lowered:
                feats["sudo_failed"] += count
                feats["has_linux"] = True
            if "新建" in rule and ("账号" in rule or "用户" in rule):
                feats["account_created"] += count
            if "管理员组" in rule:
                feats["admin_group_added"] += count
                feats["has_windows"] = True
            if "日志被清空" in rule or "audit-log-cleared" in lowered:
                feats["log_cleared"] += count
                feats["has_windows"] = True
            if "webshell" in lowered:
                feats["webshell_hits"] += count
                feats["has_web"] = True
            if "扫描" in rule:
                feats["scan_hits"] += count
                feats["has_web"] = True
            if "windows" in lowered or "登录" in rule:
                feats["has_windows"] = feats["has_windows"] or "win" in lowered
            if "ssh" in lowered:
                feats["has_ssh"] = True
                feats["has_linux"] = True
        features[host] = feats
    return features