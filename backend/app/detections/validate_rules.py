from __future__ import annotations

import re
import sys

import yaml

from app.detections.engine import TESTS_DIR, evaluate_fact_against_rule, load_all_rules

MITRE_ID_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")


def validate_all_rules_and_fixtures() -> tuple[int, int]:
    rules = load_all_rules()
    if len(rules) < 10:
        raise AssertionError(f"Expected at least 10 YAML rules, found {len(rules)}")

    seen_ids: set[str] = set()
    rules_by_id = {}
    for r in rules:
        if r.id in seen_ids:
            raise AssertionError(f"Duplicate rule ID: {r.id}")
        seen_ids.add(r.id)
        if not MITRE_ID_RE.match(r.mitre_attack.technique_id):
            raise AssertionError(f"Invalid MITRE technique ID on {r.id}: {r.mitre_attack.technique_id}")
        if not r.response_steps or not r.false_positives:
            raise AssertionError(f"Rule {r.id} must include response_steps and false_positives")
        rules_by_id[r.id] = r

    total_cases = 0
    covered_rules: set[str] = set()
    for test_file in sorted(TESTS_DIR.glob("*_test.yaml")):
        doc = yaml.safe_load(test_file.read_text(encoding="utf-8"))
        rule_id = doc["rule_id"]
        if rule_id not in rules_by_id:
            raise AssertionError(f"Test file {test_file.name} references unknown rule {rule_id}")
        rule = rules_by_id[rule_id]
        cases = doc.get("cases", [])
        has_pos = False
        has_neg = False
        for case in cases:
            total_cases += 1
            expected = bool(case["should_trigger"])
            actual = evaluate_fact_against_rule(case["fact"], rule)
            if actual != expected:
                raise AssertionError(
                    f"Fixture {rule_id}::{case['name']} expected should_trigger={expected}, got {actual}"
                )
            if expected:
                has_pos = True
            else:
                has_neg = True
        if not (has_pos and has_neg):
            raise AssertionError(f"Rule {rule_id} must have at least 1 positive and 1 negative test case")
        covered_rules.add(rule_id)

    missing = set(rules_by_id) - covered_rules
    if missing:
        raise AssertionError(f"Rules missing test fixtures: {sorted(missing)}")

    return len(rules), total_cases


if __name__ == "__main__":
    rcount, ccount = validate_all_rules_and_fixtures()
    print(f"Validated {rcount} SOC detection rules across {ccount} positive/negative fixture cases.")
    sys.exit(0)
