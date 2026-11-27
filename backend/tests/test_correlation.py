"""app/engine/correlation.py：攻击阶段分类、攻击链构建、攻击路径与失陷判定。"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from app.engine import correlation

UTC = timezone.utc
BASE = datetime(2024, 10, 10, 10, 0, tzinfo=UTC)


def _alert(rule_name, host, src_ip="1.1.1.1", minutes=0, severity="high", **extra):
    """构造一条简化告警文档。"""
    moment = (BASE + timedelta(minutes=minutes)).isoformat()
    return {
        "id": f"{src_ip}-{rule_name}-{minutes}",
        "rule_name": rule_name,
        "host": host,
        "src_ip": src_ip,
        "severity": severity,
        "first_seen": moment,
        "last_seen": moment,
        "count": 1,
        "risk_score": extra.pop("risk_score", 5.0),
        **extra,
    }


# ---------------- 阶段分类 ----------------


def test_classify_stage_by_rule_name():
    assert correlation.classify_stage("目录扫描/爆破")[0] == "recon"
    assert correlation.classify_stage("SQL 注入攻击")[0] == "exploit"
    assert correlation.classify_stage("SSH 暴力破解")[0] == "credential"
    assert correlation.classify_stage("命令注入攻击")[0] == "execution"
    assert correlation.classify_stage("非工作时间远程桌面登录")[0] == "lateral"
    assert correlation.classify_stage("安装系统服务")[0] == "persistence"
    assert correlation.classify_stage("安全日志被清空")[0] == "impact"
    assert correlation.classify_stage("某个未知规则")[0] == "other"


def test_classify_stage_uses_tags():
    """规则名识别不出来时可以靠标签兜底。"""
    assert correlation.classify_stage("rule", tags=["brute-force"])[0] == "credential"


def test_stage_depth_ordering():
    assert correlation.stage_depth("recon") < correlation.stage_depth("exploit")
    assert correlation.stage_depth("exploit") < correlation.stage_depth("impact")
    assert correlation.stage_depth("other") == 0


# ---------------- 攻击链构建 ----------------


def test_build_chain_from_multiple_rules():
    """同一源的多条规则命中会串成一条链。"""
    alerts = [
        _alert("目录扫描/爆破", "web-01", minutes=0),
        _alert("SQL 注入攻击", "web-01", minutes=5, severity="critical"),
        _alert("命令注入攻击", "web-01", minutes=10, severity="critical"),
    ]
    chains = correlation.build_chains(alerts)
    assert len(chains) == 1
    chain = chains[0]
    assert chain["src_ip"] == "1.1.1.1"
    assert chain["rule_count"] == 3
    assert chain["stages"] == ["recon", "exploit", "execution"]
    assert chain["advanced"] is True
    assert chain["hosts"] == ["web-01"]


def test_single_rule_is_not_a_chain_by_default():
    """只有一条规则的源默认不当作攻击链。"""
    alerts = [_alert("目录扫描/爆破", "web-01")]
    assert correlation.build_chains(alerts) == []
    # 但详情页需要看得到
    assert len(correlation.build_chains(alerts, include_single=True)) == 1


def test_window_splits_chains():
    """间隔超过窗口的告警会被切成两条链。"""
    alerts = [
        _alert("目录扫描/爆破", "web-01", minutes=0),
        _alert("SQL 注入攻击", "web-01", minutes=5),
        # 3 小时后另一次攻击
        _alert("SSH 暴力破解", "web-02", minutes=180),
        _alert("账号被锁定", "web-02", minutes=185),
    ]
    chains = correlation.build_chains(alerts, window_minutes=120)
    assert len(chains) == 2


def test_different_sources_are_separate_chains():
    """不同源 IP 的告警互不关联。"""
    alerts = [
        _alert("目录扫描/爆破", "web-01", src_ip="1.1.1.1", minutes=0),
        _alert("SQL 注入攻击", "web-01", src_ip="1.1.1.1", minutes=5),
        _alert("目录扫描/爆破", "web-02", src_ip="2.2.2.2", minutes=0),
        _alert("SQL 注入攻击", "web-02", src_ip="2.2.2.2", minutes=5),
    ]
    chains = correlation.build_chains(alerts)
    assert len(chains) == 2
    assert {chain["src_ip"] for chain in chains} == {"1.1.1.1", "2.2.2.2"}


def test_lateral_movement_across_hosts():
    """攻击从 A 打到 B 算作横向移动，链上记录多台资产。"""
    alerts = [
        _alert("SSH 暴力破解", "jump-01", minutes=0),
        _alert("命令注入攻击", "jump-01", minutes=10),
        _alert("非工作时间远程桌面登录", "db-01", minutes=20),
    ]
    chain = correlation.build_chains(alerts)[0]
    assert chain["hosts"] == ["db-01", "jump-01"]
    assert "lateral" in chain["stages"]
    assert chain["advanced"] is True


def test_chain_sorted_by_depth_and_risk():
    """链条按推进深度与风险分排序，最危险的排在最前。"""
    shallow = [
        _alert("目录扫描/爆破", "a", src_ip="1.1.1.1", minutes=0),
        _alert("扫描器 UA", "a", src_ip="1.1.1.1", minutes=1),
    ]
    deep = [
        _alert("目录扫描/爆破", "b", src_ip="2.2.2.2", minutes=0),
        _alert("安全日志被清空", "b", src_ip="2.2.2.2", minutes=5, severity="critical"),
    ]
    chains = correlation.build_chains(shallow + deep)
    assert chains[0]["src_ip"] == "2.2.2.2"


def test_alerts_without_time_are_skipped():
    """没有可用时间的告警不参与关联（无法排序）。"""
    alerts = [{"rule_name": "SQL 注入攻击", "host": "h", "src_ip": "1.1.1.1"}]
    assert correlation.build_chains(alerts, include_single=True) == []


# ---------------- 攻击路径 ----------------


def test_trace_path_steps_in_time_order():
    """攻击路径按时间顺序列出每一步。"""
    alerts = [
        _alert("目录扫描/爆破", "web-01", minutes=0),
        _alert("SQL 注入攻击", "web-01", minutes=10),
        _alert("远程桌面登录", "db-01", minutes=20),
    ]
    chain = correlation.build_chains(alerts)[0]
    path = correlation.trace_path(chain)
    assert [step["step"] for step in path["steps"]] == [1, 2, 3]
    assert [step["host"] for step in path["steps"]] == ["web-01", "web-01", "db-01"]
    # 资产首次被打到的顺序
    assert [item["host"] for item in path["host_sequence"]] == ["web-01", "db-01"]


# ---------------- 失陷判定 ----------------


def test_detect_compromised_by_stage():
    """命中执行/横向/持久化/影响阶段的资产判为疑似失陷。"""
    alerts = [
        _alert("目录扫描/爆破", "web-01", minutes=0),
        _alert("命令注入攻击", "web-01", minutes=10, severity="critical"),
    ]
    chain = correlation.build_chains(alerts)[0]
    suspects = correlation.detect_compromised(chain)
    assert len(suspects) == 1
    assert suspects[0]["host"] == "web-01"
    assert any("命令执行" in reason for reason in suspects[0]["reasons"])


def test_detect_compromised_by_critical_severity():
    """即便阶段不明，critical 等级也视为疑点。"""
    alerts = [
        _alert("目录扫描/爆破", "web-01", minutes=0),
        _alert("某未知规则", "web-01", minutes=5, severity="critical"),
    ]
    chain = correlation.build_chains(alerts)[0]
    suspects = correlation.detect_compromised(chain)
    assert suspects[0]["host"] == "web-01"
    assert any("严重等级" in reason for reason in suspects[0]["reasons"])


def test_recon_only_host_not_marked_compromised():
    """只被扫描过的资产不算失陷。"""
    alerts = [
        _alert("目录扫描/爆破", "web-01", minutes=0),
        _alert("扫描器 UA", "web-01", minutes=5),
    ]
    chain = correlation.build_chains(alerts)[0]
    assert correlation.detect_compromised(chain) == []


# ---------------- 影响范围 ----------------


def test_impact_of_chain():
    """影响范围包含波及资产、规则、阶段与高危告警数。"""
    alerts = [
        _alert("目录扫描/爆破", "web-01", minutes=0),
        _alert("SQL 注入攻击", "web-02", minutes=5, severity="critical"),
    ]
    chain = correlation.build_chains(alerts)[0]
    impact = correlation.impact_of(chain)
    assert impact["affected_count"] == 2
    assert set(impact["affected_hosts"]) == {"web-01", "web-02"}
    assert impact["high_risk_alerts"] >= 1