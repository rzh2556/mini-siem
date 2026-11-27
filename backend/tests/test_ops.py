"""app/ops/store.py 与 compliance.py：漏洞生命周期、合规基线、知识库。"""
from __future__ import annotations

import asyncio

import pytest

from app.assets.store import AssetStore
from app.ops.compliance import (
    BASELINES,
    baseline_by_key,
    check_admin_group,
    check_audit_log_cleared,
    check_root_remote_login,
    run_baselines,
)
from app.ops.store import OpsError, OperationsStore, severity_from_cvss


@pytest.fixture
def store(tmp_path):
    assets = AssetStore(str(tmp_path / "ops.db"))
    yield OperationsStore(assets.connection, assets.lock)
    assets.close()


# ---------------- 漏洞 ----------------


def test_add_vuln_infers_severity_from_cvss(store):
    """未指定等级时按 CVSS 分值推断。"""
    vuln = store.add_vuln({"title": "OpenSSL 漏洞", "cvss": 9.8})
    assert vuln["severity"] == "critical"
    assert vuln["status"] == "discovered"


def test_severity_from_cvss_thresholds():
    assert severity_from_cvss(9.5) == "critical"
    assert severity_from_cvss(7.0) == "high"
    assert severity_from_cvss(4.0) == "medium"
    assert severity_from_cvss(1.0) == "low"


def test_vuln_requires_title(store):
    with pytest.raises(OpsError, match="标题"):
        store.add_vuln({"title": "  "})


def test_vuln_lifecycle(store):
    """发现 → 评估 → 修复中 → 已修复 → 已复核，并记录时间戳。"""
    vuln = store.add_vuln({"title": "v", "hostname": "web-01"})
    vid = int(vuln["id"])

    assert store.update_vuln(vid, {"status": "assessing"})["status"] == "assessing"
    assert store.update_vuln(vid, {"status": "fixing"})["status"] == "fixing"
    fixed = store.update_vuln(vid, {"status": "fixed"})
    assert fixed["status"] == "fixed" and fixed["fixed_at"] is not None
    verified = store.update_vuln(vid, {"status": "verified"})
    assert verified["verified_at"] is not None


def test_vuln_invalid_transition(store):
    """已复核的漏洞不能再流转。"""
    vid = int(store.add_vuln({"title": "v"})["id"])
    for status in ("assessing", "fixing", "fixed", "verified"):
        store.update_vuln(vid, {"status": status})
    with pytest.raises(OpsError, match="不能从"):
        store.update_vuln(vid, {"status": "fixing"})


def test_vuln_review_rejected_can_back_to_fixing(store):
    """复核不通过可以退回修复中。"""
    vid = int(store.add_vuln({"title": "v"})["id"])
    for status in ("assessing", "fixing", "fixed"):
        store.update_vuln(vid, {"status": status})
    assert store.update_vuln(vid, {"status": "fixing"})["status"] == "fixing"


def test_vuln_bulk_import(store):
    result = store.bulk_add_vulns(
        [{"title": "a", "cvss": 7.5}, {"title": ""}, {"title": "b"}], source="nessus"
    )
    assert result == {"imported": 2, "skipped": 1}


def test_vuln_list_and_stats(store):
    store.add_vuln({"title": "cve-1", "hostname": "web-01", "cvss": 9.0})
    store.add_vuln({"title": "cve-2", "hostname": "db-02", "cvss": 5.0})
    assert store.list_vulns()[0] == 2
    assert store.list_vulns(severity="critical")[0] == 1
    assert store.list_vulns(hostname="db-02")[0] == 1
    assert store.list_vulns(keyword="cve-1")[0] == 1

    stats = store.vuln_stats()
    assert stats["total"] == 2
    assert stats["by_severity"]["critical"] == 1
    assert stats["by_status"]["discovered"] == 2


def test_vuln_delete(store):
    vid = int(store.add_vuln({"title": "v"})["id"])
    assert store.delete_vuln(vid) is True
    assert store.delete_vuln(vid) is False


# ---------------- 合规 ----------------


def test_check_root_remote_login():
    """有 root 登录成功记录即判不通过。"""
    status, detail = check_root_remote_login({"has_ssh": True, "root_login_success": 2})
    assert status == "fail"
    assert "2 次" in detail
    assert check_root_remote_login({"has_ssh": True, "root_login_success": 0})[0] == "pass"
    # 没有 SSH 日志时为 unknown，而不是假装通过
    assert check_root_remote_login({"has_ssh": False})[0] == "unknown"


def test_check_audit_log_cleared():
    assert check_audit_log_cleared({"has_windows": True, "log_cleared": 1})[0] == "fail"
    assert check_audit_log_cleared({"has_windows": True, "log_cleared": 0})[0] == "pass"
    assert check_audit_log_cleared({"has_windows": False})[0] == "unknown"


def test_check_admin_group():
    assert check_admin_group({"has_windows": True, "admin_group_added": 1})[0] == "fail"


def test_baselines_defined():
    """所有基线项都有唯一 ID 与判定函数。"""
    ids = [item.item_id for baseline in BASELINES for item in baseline.items]
    assert len(ids) == len(set(ids))
    assert baseline_by_key("linux-basic") is not None
    assert baseline_by_key("nope") is None


def test_run_baselines_produces_results():
    """对每台主机 × 每个基线项生成一条结果。"""
    features = {
        "web-01": {"has_ssh": True, "root_login_success": 1},
        "db-02": {"has_ssh": False},
    }
    results = asyncio.run(run_baselines(features, "linux-basic"))
    baseline = baseline_by_key("linux-basic")
    assert len(results) == len(baseline.items) * 2
    # web-01 的 root 登录项应判 fail
    root_items = [r for r in results if r["item_id"] == "linux-root-login"]
    assert any(r["hostname"] == "web-01" and r["status"] == "fail" for r in root_items)


def test_run_baselines_isolates_item_errors():
    """单个基线项抛异常时记为 unknown，不影响其它项。"""
    from app.ops import compliance

    original = compliance.BASELINES

    def boom(_features):
        raise RuntimeError("炸了")

    broken = type(original[0])(
        key="broken",
        name="坏基线",
        items=[type(original[0].items[0])("bad", "坏项", "描述", boom)],
    )
    compliance.BASELINES = (broken,)
    try:
        results = asyncio.run(run_baselines({"h": {}}, "broken"))
        assert results[0]["status"] == "unknown"
        assert "炸了" in results[0]["detail"]
    finally:
        compliance.BASELINES = original


def test_save_and_list_compliance(store):
    """合规结果覆盖保存，同一基线只留最新一次。"""
    results = [
        {"item_id": "a", "title": "A", "hostname": "h1", "status": "pass", "detail": "ok"},
        {"item_id": "b", "title": "B", "hostname": "h1", "status": "fail", "detail": "bad"},
    ]
    store.save_compliance(results, "linux-basic")
    assert len(store.list_compliance("linux-basic")) == 2
    # 再存一次会覆盖
    store.save_compliance(results[:1], "linux-basic")
    assert len(store.list_compliance("linux-basic")) == 1

    stats = store.compliance_stats()
    assert stats["total"] == 1
    assert stats["pass_rate"] == 100.0


# ---------------- 知识库 ----------------


def test_add_article(store):
    article = store.add_article(
        {"title": "SQL 注入处置", "category": "处置手册", "tags": ["sql", "web"], "content": "正文"}
    )
    assert article["tags"] == ["sql", "web"]
    assert article["category"] == "处置手册"


def test_article_requires_title_and_content(store):
    with pytest.raises(OpsError, match="不能为空"):
        store.add_article({"title": "t", "content": "  "})


def test_list_articles_returns_excerpt(store):
    store.add_article({"title": "长文", "content": "x" * 500})
    total, items, categories = store.list_articles()
    assert total == 1
    # 列表只返回摘要，不含完整正文
    assert len(items[0]["excerpt"]) == 200
    assert "content" not in items[0]
    assert categories["其他"] == 1


def test_article_search_and_update(store):
    article = store.add_article({"title": "SSH 暴破", "content": "处置步骤"})
    assert store.list_articles(keyword="SSH")[0] == 1
    updated = store.update_article(int(article["id"]), {"title": "SSH 爆破处置"})
    assert updated["title"] == "SSH 爆破处置"


def test_delete_article(store):
    article = store.add_article({"title": "t", "content": "c"})
    assert store.delete_article(int(article["id"])) is True
    assert store.delete_article(int(article["id"])) is False