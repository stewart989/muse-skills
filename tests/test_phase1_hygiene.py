"""Phase 1 & Phase 2.2 verification: zero-trace purge, AGENTS.md budget, and AST static gates."""

from __future__ import annotations

import pathlib

from tools.repo_lint import (
    AGENTS_MAX_BYTES,
    check_billing_no_float_ast,
    check_csv_skipinitialspace_ast,
    check_markdown_broken_lists,
    check_text_hygiene,
    check_workflow_gateway_ast,
    scan_repository,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]


def test_full_repository_static_and_zero_trace_gates_pass() -> None:
    violations = scan_repository(REPO_ROOT)
    assert violations == [], "\n".join(v.format() for v in violations)


def test_agents_md_budget_and_core_principles() -> None:
    agents_path = REPO_ROOT / "AGENTS.md"
    assert agents_path.is_file()
    raw = agents_path.read_bytes()
    assert len(raw) <= AGENTS_MAX_BYTES
    text = raw.decode("utf-8")
    assert "最低权限渠道" in text
    assert "计算与决策分离" in text


def test_dirty_sponsor_and_funding_assets_purged() -> None:
    legacy_funding = "".join(["FUND", "ING.yml"])
    legacy_sponsor = "".join(["spon", "sor"])
    assert not (REPO_ROOT / ".github" / legacy_funding).exists()
    assert not (REPO_ROOT / "assets" / legacy_sponsor).exists()
    assert not (REPO_ROOT / "assets").exists()


def test_readme_contains_all_300_sanitized_contracts() -> None:
    readme_text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert check_markdown_broken_lists(readme_text, "README.md") == []
    assert check_text_hygiene(readme_text, "README.md") == []
    for idx in range(1, 301):
        assert f"| {idx:03d} |" in readme_text


def test_ast_gate_blocks_csv_reader_without_skipinitialspace() -> None:
    bad_src_1 = "import csv\ndef load(buf):\n    return list(csv.reader(buf))\n"
    bad_src_2 = (
        "from csv import DictReader\n"
        "def load(buf):\n"
        "    return list(DictReader(buf, skipinitialspace=False))\n"
    )
    good_src = (
        "import csv\ndef load(buf):\n    return list(csv.reader(buf, skipinitialspace=True))\n"
    )

    v1 = check_csv_skipinitialspace_ast(bad_src_1, "bad1.py")
    v2 = check_csv_skipinitialspace_ast(bad_src_2, "bad2.py")
    v_ok = check_csv_skipinitialspace_ast(good_src, "good.py")

    assert len(v1) == 1
    assert v1[0].rule == "AST-CSV-001"
    assert len(v2) == 1
    assert v2[0].rule == "AST-CSV-001"
    assert v_ok == []


def test_ast_gate_blocks_float_in_billing_engine() -> None:
    bad_float = "def calc(x: str) -> float:\n    return float(x) + 0.5\n"
    v = check_billing_no_float_ast(bad_float, "billing.py")
    assert len(v) >= 2
    assert {item.rule for item in v} == {"AST-DEC-001", "AST-DEC-002"}


def test_ast_gate_blocks_unguarded_public_workflow_entry() -> None:
    unguarded = "def unsafe_workflow(raw_csv: str) -> str:\n    return raw_csv.strip()\n"
    guarded_transitive = (
        "from muse_skills.security.gateway import inspect_and_sanitize_input\n"
        "def _helper(text: str) -> str:\n"
        "    return inspect_and_sanitize_input(text).sanitized_text\n"
        "def safe_workflow(raw_csv: str) -> str:\n"
        "    return _helper(raw_csv)\n"
    )
    v_bad = check_workflow_gateway_ast(unguarded, "workflows.py")
    v_good = check_workflow_gateway_ast(guarded_transitive, "workflows.py")

    assert len(v_bad) == 1
    assert v_bad[0].rule == "AST-SEC-001"
    assert v_good == []


def test_doc_hygiene_scanner_catches_synthetic_violations() -> None:
    # Assemble synthetic bad strings dynamically so test source itself stays 100% clean
    inv_line = "".join(["我的邀请", "码：", "SYNTH99A"])
    cky_line = "".join(["装免费插件 ", "Cookie", "-Editor"])
    sch_line = "".join(["双十一攻略，适合", "10月", "发"])
    broken_md = "\n".join(["1. 第一步", "1. 第二步"])

    assert len(check_text_hygiene(inv_line, "doc.md")) == 1
    assert len(check_text_hygiene(cky_line, "doc.md")) == 1
    assert len(check_text_hygiene(sch_line, "doc.md")) == 1
    assert len(check_markdown_broken_lists(broken_md, "doc.md")) == 1
