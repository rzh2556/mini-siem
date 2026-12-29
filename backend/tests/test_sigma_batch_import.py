"""批量 Sigma 导入（/rules/import-sigma documents 数组）的单元测试。"""
from __future__ import annotations

import asyncio
import types

import pytest
from fastapi import HTTPException

from app.api import rules as rules_api
from app.engine.matcher import RuleEngine
from app.engine.rule_loader import RuleLoader
from app.models.schemas import SigmaImportDocument, SigmaImportRequest


def _rule(title: str, eid: int, sid: str) -> str:
    return (
        f"title: {title}\n"
        f"id: {sid}\n"
        "level: high\n"
        "logsource:\n"
        "  product: windows\n"
        "detection:\n"
        f"  sel: {{EventID: {eid}}}\n"
        "  condition: sel\n"
    )


@pytest.fixture
def fake_state(tmp_path, monkeypatch):
    loader = RuleLoader(str(tmp_path / "rules"))
    engine = RuleEngine()
    fake = types.SimpleNamespace(loader=loader, engine=engine, pipeline=None)
    monkeypatch.setattr(rules_api, "state", fake)
    return fake


def _import(payload: SigmaImportRequest):
    return asyncio.run(rules_api.import_sigma_rules(payload))


def test_batch_documents_imported_and_bad_file_isolated(fake_state):
    docs = [
        SigmaImportDocument(name="a.yml", content=_rule("RuleA", 4625, "11111111-1111-1111-1111-111111111111")),
        SigmaImportDocument(name="b.yml", content=_rule("RuleB", 4624, "22222222-2222-2222-2222-222222222222")),
        SigmaImportDocument(name="bad.yml", content="title: [unclosed\n  bad yaml"),
    ]
    res = _import(SigmaImportRequest(documents=docs))
    assert res.imported == 2
    assert res.failed == 1
    assert res.skipped == 0
    by_source = {item.source: item for item in res.items}
    assert by_source["a.yml"].status == "imported"
    assert by_source["b.yml"].status == "imported"
    assert by_source["bad.yml"].status == "error"
    assert "YAML" in by_source["bad.yml"].error
    # 两个规则确实写入了 managed 规则文件并可被 loader 读取
    ids = {rule.id for rule in fake_state.loader.rules}
    assert "sigma-111111111111" in ids and "sigma-222222222222" in ids


def test_single_content_legacy_still_supported(fake_state):
    res = _import(SigmaImportRequest(content=_rule("RuleC", 4625, "33333333-3333-3333-3333-333333333333")))
    assert res.imported == 1 and res.failed == 0
    assert res.items[0].source == ""
    assert any(r.id == "sigma-333333333333" for r in fake_state.loader.rules)


def test_multi_documents_in_single_content(fake_state):
    content = (
        _rule("M1", 1, "aaaaaaaa-0000-0000-0000-000000000001")
        + "---\n"
        + _rule("M2", 2, "bbbbbbbb-0000-0000-0000-000000000002")
    )
    res = _import(SigmaImportRequest(content=content))
    assert res.imported == 2
    assert len(res.items) == 2


def test_duplicate_rule_id_in_batch_skipped_unless_overwrite(fake_state):
    dup = [
        SigmaImportDocument(name="d1.yml", content=_rule("Dup1", 4000, "44444444-4444-4444-4444-444444444444")),
        SigmaImportDocument(name="d2.yml", content=_rule("Dup2", 4001, "44444444-4444-4444-4444-444444444444")),
    ]
    res = _import(SigmaImportRequest(documents=dup, overwrite=False))
    assert res.imported == 1 and res.skipped == 1
    assert res.items[1].source == "d2.yml" and res.items[1].status == "skipped"

    # 勾选覆盖：同一批内后出现的版本覆盖前一个
    res2 = _import(SigmaImportRequest(documents=dup, overwrite=True))
    assert res2.imported == 2 and res2.skipped == 0
    rules = {r.id: r for r in fake_state.loader.rules}
    rule = rules["sigma-444444444444"]
    assert rule.name == "Dup2"
    assert rule.all_of[0].equals == 4001


def test_existing_rule_skipped_without_overwrite_and_replaced_with_overwrite(fake_state):
    sid = "55555555-5555-5555-5555-555555555555"
    first = _import(SigmaImportRequest(content=_rule("Orig", 10, sid)))
    assert first.imported == 1
    again = _import(
        SigmaImportRequest(documents=[SigmaImportDocument(name="x.yml", content=_rule("New", 20, sid))])
    )
    assert again.skipped == 1 and again.imported == 0
    replaced = _import(
        SigmaImportRequest(
            documents=[SigmaImportDocument(name="x.yml", content=_rule("New", 20, sid))], overwrite=True
        )
    )
    assert replaced.imported == 1
    rule = {r.id: r for r in fake_state.loader.rules}["sigma-555555555555"]
    assert rule.name == "New" and rule.all_of[0].equals == 20


def test_empty_and_too_many_documents_rejected(fake_state):
    with pytest.raises(HTTPException) as exc:
        _import(SigmaImportRequest(content="  ", documents=[]))
    assert exc.value.status_code == 400
    with pytest.raises(HTTPException) as exc:
        _import(SigmaImportRequest(documents=[SigmaImportDocument(name="x", content="title: x")] * 501))
    assert exc.value.status_code == 413


def test_one_document_with_split_or_rules_still_counts_as_item(fake_state):
    content = """
title: Split
id: 66666666-6666-6666-6666-666666666666
detection:
  a: {EventID: 1}
  b: {EventID: 2}
  condition: a or b
"""
    res = _import(SigmaImportRequest(documents=[SigmaImportDocument(name="split.yml", content=content)]))
    assert res.imported == 1
    assert len(res.items[0].rule_ids) == 2
    assert {r.id for r in fake_state.loader.rules} == {
        "sigma-666666666666-1",
        "sigma-666666666666-2",
    }
