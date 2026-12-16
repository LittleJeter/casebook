from __future__ import annotations

import pytest
import yaml

from app.detections.engine import TESTS_DIR, evaluate_fact_against_rule, load_all_rules
from app.detections.validate_rules import validate_all_rules_and_fixtures


def _collect_fixture_cases() -> list[tuple[str, str, dict, bool]]:
    out = []
    for path in sorted(TESTS_DIR.glob("*_test.yaml")):
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        rid = doc["rule_id"]
        for c in doc["cases"]:
            out.append((rid, c["name"], c["fact"], bool(c["should_trigger"])))
    return out


def test_validate_all_soc_rules() -> None:
    rule_count, case_count = validate_all_rules_and_fixtures()
    assert rule_count == 10
    assert case_count >= 20


@pytest.mark.parametrize(
    ("rule_id", "case_name", "fact", "expected"),
    _collect_fixture_cases(),
    ids=lambda val: val if isinstance(val, str) else None,
)
def test_soc_rule_fixture_case(
    rule_id: str, case_name: str, fact: dict, expected: bool
) -> None:
    rules_by_id = {r.id: r for r in load_all_rules()}
    assert evaluate_fact_against_rule(fact, rules_by_id[rule_id]) is expected
