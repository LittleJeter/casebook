from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

DETECTIONS_DIR = Path(__file__).resolve().parents[2] / "detections"
RULES_DIR = DETECTIONS_DIR / "rules"
TESTS_DIR = DETECTIONS_DIR / "tests"


class MitreMapping(BaseModel):
    tactic: str
    technique_id: str
    technique_name: str


class RuleConditions(BaseModel):
    source: str
    all_of: dict[str, Any] = Field(default_factory=dict)
    any_of: list[dict[str, Any]] = Field(default_factory=list)
    exclude_if: list[dict[str, Any]] = Field(default_factory=list)


class SocDetectionRule(BaseModel):
    id: str
    name: str
    description: str
    severity: str
    enabled_by_default: bool = True
    log_source: str
    mitre_attack: MitreMapping
    conditions: RuleConditions
    rationale: str
    false_positives: list[str]
    response_steps: list[str]
    raw_yaml: str = ""


def load_all_rules() -> list[SocDetectionRule]:
    rules: list[SocDetectionRule] = []
    for path in sorted(RULES_DIR.glob("*.yaml")):
        raw = path.read_text(encoding="utf-8")
        parsed = yaml.safe_load(raw)
        rule = SocDetectionRule.model_validate({**parsed, "raw_yaml": raw})
        rules.append(rule)
    return rules


def _match_clause(fact: dict[str, Any], clause: dict[str, Any]) -> bool:
    for field, expected in clause.items():
        actual = fact.get(field)
        if isinstance(expected, dict):
            if "in" in expected and actual not in expected["in"]:
                return False
            if "gte" in expected and (actual is None or float(actual) < float(expected["gte"])):
                return False
            if "lte" in expected and (actual is None or float(actual) > float(expected["lte"])):
                return False
            if "contains" in expected:
                if actual is None or str(expected["contains"]).lower() not in str(actual).lower():
                    return False
        else:
            if actual != expected:
                return False
    return True


def evaluate_fact_against_rule(fact: dict[str, Any], rule: SocDetectionRule) -> bool:
    cond = rule.conditions
    if fact.get("source") != cond.source:
        return False
    if cond.all_of and not _match_clause(fact, cond.all_of):
        return False
    if cond.any_of and not any(_match_clause(fact, sub) for sub in cond.any_of):
        return False
    if cond.exclude_if and any(_match_clause(fact, ex) for ex in cond.exclude_if):
        return False
    return True


def build_facts_from_forensics(
    email_data: dict[str, Any],
    edr_data: dict[str, Any],
    net_data: dict[str, Any],
    iocs: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    facts: list[dict[str, Any]] = []

    if email_data.get("present"):
        deceptive_link = any(lnk.get("deceptive_mismatch") for lnk in email_data.get("links", []))
        high_risk_att = any(
            att.get("risk_level") == "high_risk_executable_or_macro"
            for att in email_data.get("attachments", [])
        )
        reply_mismatch = bool(
            email_data.get("reply_to_domain")
            and email_data.get("from_domain")
            and email_data["reply_to_domain"] != email_data["from_domain"]
        )
        facts.append(
            {
                "source": "email",
                "dmarc": email_data["authentication"]["dmarc"],
                "spf": email_data["authentication"]["spf"],
                "is_lookalike": bool(email_data["lookalike"]["is_lookalike"]),
                "reply_to_mismatch": reply_mismatch,
                "deceptive_link": deceptive_link,
                "high_risk_attachment": high_risk_att,
                "sender_domain": email_data.get("from_domain", ""),
                "evidence_summary": (
                    f"Email From '{email_data.get('from_addr')}' (DMARC={email_data['authentication']['dmarc']}, "
                    f"lookalike={email_data['lookalike']['is_lookalike']}, deceptive_link={deceptive_link}, "
                    f"high_risk_attachment={high_risk_att})"
                ),
            }
        )

    for proc in edr_data.get("flattened_processes", []):
        deob = proc["deobfuscation"]
        flags = set(proc.get("lineage_flags", []))
        markers = set(deob.get("suspicious_markers", []))
        facts.append(
            {
                "source": "process",
                "executable": proc["executable"].lower(),
                "process_path": proc["image"],
                "command_line": deob["raw_command"],
                "parent_is_office_or_explorer": "OFFICE_OR_EXPLORER_SPAWNED_LOLBIN" in flags,
                "is_lolbin": bool(deob["is_lolbin"]),
                "was_obfuscated": bool(deob["was_obfuscated"]),
                "has_download_cradle": bool(
                    markers & {"remote_download_cradle", "web_download", "invoke_expression_eval"}
                ),
                "lolbin_network_egress": "LOLBIN_EXTERNAL_EGRESS" in flags,
                "persistence_created": bool(
                    flags & {"SCHEDULED_TASK_PERSISTENCE", "REGISTRY_RUN_PERSISTENCE"}
                ),
                "lsass_or_cred_dump": bool(
                    "LSASS_MEMORY_ACCESS" in flags
                    or (markers & {"lsass_credential_target", "minidump_credential_dump"})
                ),
                "evidence_summary": (
                    f"{proc['executable']} (PID {proc['pid']}): {deob['decoded_command'] or deob['raw_command']}"
                ),
            }
        )

    for b in net_data.get("beacons", []):
        facts.append(
            {
                "source": "network_beacon",
                "dest_ip": b["dest_ip"],
                "dest_port": b["dest_port"],
                "process_image": b["process_image"].lower(),
                "is_periodic_beacon": bool(b["is_periodic_beacon"]),
                "callback_count": int(b["callback_count"]),
                "jitter_cv": float(b["jitter_cv"]),
                "evidence_summary": (
                    f"{b['process_image']} -> {b['dest_ip']}:{b['dest_port']} "
                    f"({b['callback_count']} callbacks, mean {b['mean_interval_seconds']}s, CV={b['jitter_cv']})"
                ),
            }
        )

    for d in net_data.get("dns_analysis", []):
        facts.append(
            {
                "source": "dns_query",
                "query_domain": d["base_domain"],
                "query_count": int(d["query_count"]),
                "max_entropy": float(d["max_entropy"]),
                "is_high_entropy_dns": bool(d["is_tunnel_or_dga"]),
                "evidence_summary": (
                    f"DNS {d['base_domain']} ({d['query_count']} queries, max Shannon entropy {d['max_entropy']} bits/char)"
                ),
            }
        )

    for ioc in iocs:
        if ioc["ioc_type"] in {"ipv4", "domain", "url"}:
            facts.append(
                {
                    "source": "ioc",
                    "ioc_type": ioc["ioc_type"],
                    "intel_verdict": ioc["verdict"],
                    "confidence": int(ioc["confidence"]),
                    "first_seen_days": ioc["first_seen_days"] if ioc["first_seen_days"] is not None else 9999,
                    "query_domain": ioc["raw_value"] if ioc["ioc_type"] == "domain" else "",
                    "evidence_summary": (
                        f"{ioc['defanged_value']} attributed to {ioc['threat_family']} "
                        f"(confidence {ioc['confidence']}%, {ioc['local_context']})"
                    ),
                }
            )

    return facts


def _matches_active_tuning(
    rule_id: str,
    fact: dict[str, Any],
    active_tuning_rules: list[dict[str, Any]],
) -> dict[str, Any] | None:
    for tr in active_tuning_rules:
        if tr["rule_id"] != rule_id:
            continue
        field = tr["scope_field"]
        val = tr["scope_value"].lower()
        target = str(fact.get(field, "")).lower()
        if val and target and val in target:
            return tr
    return None


def evaluate_case_detections(
    facts: list[dict[str, Any]],
    rules: list[SocDetectionRule],
    enabled_map: dict[str, bool],
    active_tuning_rules: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    tuning = active_tuning_rules or []
    hits: list[dict[str, Any]] = []

    for rule in rules:
        if not enabled_map.get(rule.id, rule.enabled_by_default):
            continue
        for fact in facts:
            if evaluate_fact_against_rule(fact, rule):
                matched_tuning = _matches_active_tuning(rule.id, fact, tuning)
                hits.append(
                    {
                        "rule_id": rule.id,
                        "rule_name": rule.name,
                        "severity": rule.severity,
                        "log_source": rule.log_source,
                        "mitre_tactic": rule.mitre_attack.tactic,
                        "mitre_technique": rule.mitre_attack.technique_id,
                        "mitre_technique_name": rule.mitre_attack.technique_name,
                        "evidence": str(fact.get("evidence_summary", rule.description)),
                        "suppressed": matched_tuning is not None,
                        "suppressed_by": matched_tuning["justification"] if matched_tuning else None,
                        "response_steps": rule.response_steps,
                    }
                )
                break

    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    hits.sort(key=lambda h: (h["suppressed"], sev_rank.get(h["severity"], 9), h["rule_id"]))
    return hits


def transpile_rule_to_sigma(rule: SocDetectionRule) -> str:
    sigma_doc = {
        "title": rule.name,
        "id": rule.id.lower(),
        "status": "experimental",
        "description": rule.description,
        "author": "Casebook Detection Engineering",
        "logsource": {
            "product": "windows" if rule.log_source == "sysmon_edr" else "email_or_network",
            "service": rule.log_source,
        },
        "detection": {
            "selection": {
                "source": rule.conditions.source,
                **rule.conditions.all_of,
            },
            **(
                {"selection_any": rule.conditions.any_of}
                if rule.conditions.any_of
                else {}
            ),
            **(
                {"filter_exclude": rule.conditions.exclude_if}
                if rule.conditions.exclude_if
                else {}
            ),
            "condition": (
                "selection"
                + (" and 1 of selection_any*" if rule.conditions.any_of else "")
                + (" and not 1 of filter_exclude*" if rule.conditions.exclude_if else "")
            ),
        },
        "falsepositives": rule.false_positives,
        "level": rule.severity,
        "tags": [
            f"attack.{rule.mitre_attack.tactic.lower().replace(' ', '_')}",
            f"attack.{rule.mitre_attack.technique_id.lower()}",
        ],
    }
    return yaml.safe_dump(sigma_doc, sort_keys=False)
