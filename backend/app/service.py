from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.custody import (
    pin_evidence_item,
    synthesize_containment_cli,
    verify_case_custody_chain,
)
from app.database import (
    EvidenceLockerItem,
    InvestigationCase,
    ResponseAction,
    RuleToggle,
    TuningRule,
)
from app.detections.engine import (
    build_facts_from_forensics,
    evaluate_case_detections,
    load_all_rules,
    transpile_rule_to_sigma,
)
from app.forensics.cases import get_seeded_cases
from app.forensics.edr_tree import build_edr_process_tree
from app.forensics.email_parser import parse_eml_artifact
from app.forensics.network_c2 import analyze_c2_and_dns
from app.intel.enricher import extract_and_enrich_iocs
from app.intel.ip_whois import lookup_ip_ownership
from app.intel.stix_export import build_dfir_postmortem_markdown, build_stix_bundle

VALID_DISPOSITIONS = {
    "undetermined",
    "true_positive_contained",
    "true_positive_escalated",
    "benign_true_positive",
    "false_positive_tuned",
}

VALID_STATUSES = {"open", "investigating", "contained", "closed"}


def bootstrap_cases(db: Session, *, force_reset: bool = False) -> None:
    existing = db.scalar(select(InvestigationCase.slug).limit(1))
    if existing and not force_reset:
        return

    if force_reset:
        db.execute(delete(EvidenceLockerItem))
        db.execute(delete(ResponseAction))
        db.execute(delete(TuningRule))
        db.execute(delete(InvestigationCase))
        db.flush()

    for seed in get_seeded_cases():
        row = InvestigationCase(
            slug=seed["slug"],
            case_number=seed["case_number"],
            title=seed["title"],
            summary=seed["summary"],
            severity=seed["severity"],
            status="open",
            disposition="undetermined",
            analyst_notes="",
            host_name=seed["host_name"],
            host_ip=seed["host_ip"],
            affected_user=seed["affected_user"],
            raw_eml=seed["raw_eml"],
            edr_events_json=json.dumps(seed["edr_events"]),
            opened_at=seed["opened_at"],
            first_triaged_at=None,
            closed_at=None,
            is_active=bool(seed["is_active"]),
        )
        db.add(row)
        db.flush()
        for ev_item in seed.get("seed_evidence", []):
            pin_evidence_item(
                db,
                case_slug=seed["slug"],
                artifact_type=ev_item["artifact_type"],
                label=ev_item["label"],
                content_excerpt=ev_item["content_excerpt"],
                pinned_by="casebook.ingest@acme.io",
                note=ev_item["note"],
                pinned_at=seed["opened_at"],
            )

    rules = load_all_rules()
    for r in rules:
        if not db.get(RuleToggle, r.id):
            db.add(RuleToggle(rule_id=r.id, enabled=r.enabled_by_default))
    db.commit()


def reset_single_case(db: Session, slug: str) -> dict[str, Any]:
    seeds = {s["slug"]: s for s in get_seeded_cases()}
    if slug not in seeds:
        raise ValueError(f"Case '{slug}' is not a seeded baseline case")
    seed = seeds[slug]

    for c in db.scalars(select(InvestigationCase)):
        c.is_active = c.slug == slug

    row = db.get(InvestigationCase, slug)
    if row is None:
        bootstrap_cases(db, force_reset=True)
        return build_workbench_payload(db)

    row.status = "open"
    row.disposition = "undetermined"
    row.analyst_notes = ""
    row.raw_eml = seed["raw_eml"]
    row.edr_events_json = json.dumps(seed["edr_events"])
    row.first_triaged_at = None
    row.closed_at = None
    row.is_active = True

    db.execute(delete(EvidenceLockerItem).where(EvidenceLockerItem.case_slug == slug))
    db.execute(delete(ResponseAction).where(ResponseAction.case_slug == slug))
    db.flush()

    for ev_item in seed.get("seed_evidence", []):
        pin_evidence_item(
            db,
            case_slug=slug,
            artifact_type=ev_item["artifact_type"],
            label=ev_item["label"],
            content_excerpt=ev_item["content_excerpt"],
            pinned_by="casebook.ingest@acme.io",
            note=ev_item["note"],
            pinned_at=seed["opened_at"],
        )

    db.commit()
    return build_workbench_payload(db)


def activate_case(db: Session, slug: str) -> dict[str, Any]:
    target = db.get(InvestigationCase, slug)
    if not target:
        raise ValueError(f"Unknown case slug: {slug}")
    for c in db.scalars(select(InvestigationCase)):
        c.is_active = c.slug == slug
    db.commit()
    return build_workbench_payload(db)


def _get_active_tuning_dicts(db: Session) -> list[dict[str, Any]]:
    now = datetime.now(UTC)
    active: list[dict[str, Any]] = []
    for tr in db.scalars(select(TuningRule).order_by(TuningRule.id.desc())):
        try:
            exp = datetime.fromisoformat(tr.expires_at.replace("Z", "+00:00"))
        except ValueError:
            continue
        if exp > now:
            active.append(
                {
                    "id": tr.id,
                    "rule_id": tr.rule_id,
                    "scope_field": tr.scope_field,
                    "scope_value": tr.scope_value,
                    "justification": tr.justification,
                    "created_by": tr.created_by,
                    "created_at": tr.created_at,
                    "expires_at": tr.expires_at,
                }
            )
    return active


def build_case_dossier(
    db: Session,
    case: InvestigationCase,
    *,
    rules_cache: list[Any] | None = None,
    enabled_map: dict[str, bool] | None = None,
    tuning_rules: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    rules = rules_cache if rules_cache is not None else load_all_rules()
    en_map = (
        enabled_map
        if enabled_map is not None
        else {t.rule_id: t.enabled for t in db.scalars(select(RuleToggle))}
    )
    active_tuning = tuning_rules if tuning_rules is not None else _get_active_tuning_dicts(db)

    email_parsed = parse_eml_artifact(case.raw_eml)
    edr_events = json.loads(case.edr_events_json or "[]")
    edr_parsed = build_edr_process_tree(edr_events)
    net_parsed = analyze_c2_and_dns(edr_parsed["network_events"], edr_parsed["dns_events"])
    for b in net_parsed["beacons"]:
        try:
            b["ip_profile"] = lookup_ip_ownership(b["dest_ip"])
        except ValueError:
            b["ip_profile"] = None
    iocs = extract_and_enrich_iocs(email_parsed, edr_parsed, net_parsed)
    facts = build_facts_from_forensics(email_parsed, edr_parsed, net_parsed, iocs)
    detections = evaluate_case_detections(facts, rules, en_map, active_tuning)

    custody = verify_case_custody_chain(db, case.slug)
    actions = [
        {
            "id": a.id,
            "action_type": a.action_type,
            "target": a.target,
            "vendor_cli": a.vendor_cli,
            "executed_by": a.executed_by,
            "executed_at": a.executed_at,
        }
        for a in db.scalars(
            select(ResponseAction)
            .where(ResponseAction.case_slug == case.slug)
            .order_by(ResponseAction.id.asc())
        )
    ]

    # Recommended containment playbooks tailored to observed forensic artifacts
    recommended_playbooks: list[dict[str, str]] = []
    if any(h["log_source"] == "sysmon_edr" and not h["suppressed"] for h in detections):
        recommended_playbooks.append(
            {
                "action_type": "isolate_host",
                "label": f"Isolate Endpoint {case.host_name}",
                "target": case.host_name,
                "cli_preview": synthesize_containment_cli("isolate_host", case.host_name),
            }
        )
    if email_parsed.get("from_domain") and email_parsed["authentication"]["dmarc"] == "fail":
        dom = email_parsed["from_domain"]
        recommended_playbooks.append(
            {
                "action_type": "block_sender_domain",
                "label": f"Block Sender Domain ({dom})",
                "target": dom,
                "cli_preview": synthesize_containment_cli("block_sender_domain", dom),
            }
        )
    if any(lnk.get("deceptive_mismatch") for lnk in email_parsed.get("links", [])):
        user_email = email_parsed.get("to_addr") or case.affected_user
        recommended_playbooks.append(
            {
                "action_type": "revoke_oauth_sessions",
                "label": f"Revoke IdP / OAuth Tokens ({user_email})",
                "target": user_email,
                "cli_preview": synthesize_containment_cli("revoke_oauth_sessions", user_email),
            }
        )
    for ioc in iocs:
        if ioc["verdict"] == "malicious" and ioc["ioc_type"] == "domain":
            recommended_playbooks.append(
                {
                    "action_type": "sinkhole_c2_domain",
                    "label": f"DNS Sinkhole {ioc['defanged_value']}",
                    "target": ioc["raw_value"],
                    "cli_preview": synthesize_containment_cli("sinkhole_c2_domain", ioc["raw_value"]),
                }
            )
            break
    for ioc in iocs:
        if ioc["ioc_type"] == "sha256" and ioc["verdict"] == "malicious":
            recommended_playbooks.append(
                {
                    "action_type": "ban_sha256_hash",
                    "label": f"Fleet Hash Ban ({ioc['raw_value'][:12]}…)",
                    "target": ioc["raw_value"],
                    "cli_preview": synthesize_containment_cli("ban_sha256_hash", ioc["raw_value"]),
                }
            )
            break

    active_hits = [d for d in detections if not d["suppressed"]]
    malicious_iocs = [i for i in iocs if i["verdict"] == "malicious"]
    obfuscated_procs = [
        p for p in edr_parsed["flattened_processes"] if p["deobfuscation"]["was_obfuscated"]
    ]

    return {
        "case": {
            "slug": case.slug,
            "case_number": case.case_number,
            "title": case.title,
            "summary": case.summary,
            "severity": case.severity,
            "status": case.status,
            "disposition": case.disposition,
            "analyst_notes": case.analyst_notes,
            "host_name": case.host_name,
            "host_ip": case.host_ip,
            "affected_user": case.affected_user,
            "opened_at": case.opened_at,
            "first_triaged_at": case.first_triaged_at,
            "closed_at": case.closed_at,
        },
        "kpis": {
            "active_detections": len(active_hits),
            "suppressed_detections": len(detections) - len(active_hits),
            "malicious_iocs": len(malicious_iocs),
            "total_iocs": len(iocs),
            "process_count": len(edr_parsed["flattened_processes"]),
            "obfuscated_scripts": len(obfuscated_procs),
            "periodic_beacons": sum(1 for b in net_parsed["beacons"] if b["is_periodic_beacon"]),
            "high_entropy_dns": sum(
                1 for d in net_parsed["dns_analysis"] if d["is_tunnel_or_dga"]
            ),
            "pinned_evidence": custody["entry_count"],
            "containment_actions": len(actions),
        },
        "email": email_parsed,
        "edr": edr_parsed,
        "network": net_parsed,
        "iocs": iocs,
        "detections": detections,
        "evidence_locker": custody["blocks"],
        "custody_status": {
            "valid": custody["valid"],
            "entry_count": custody["entry_count"],
            "head_hash": custody["head_hash"],
            "broken_at_seq": custody["broken_at_seq"],
            "failure_reason": custody["failure_reason"],
        },
        "response_actions": actions,
        "recommended_playbooks": recommended_playbooks,
    }


def build_workbench_payload(db: Session) -> dict[str, Any]:
    bootstrap_cases(db)
    cases = list(db.scalars(select(InvestigationCase).order_by(InvestigationCase.case_number.asc())))
    active_case = next((c for c in cases if c.is_active), cases[0])
    rules = load_all_rules()
    en_map = {t.rule_id: t.enabled for t in db.scalars(select(RuleToggle))}
    tuning = _get_active_tuning_dicts(db)

    dossier = build_case_dossier(
        db,
        active_case,
        rules_cache=rules,
        enabled_map=en_map,
        tuning_rules=tuning,
    )

    tabs = []
    for c in cases:
        tabs.append(
            {
                "slug": c.slug,
                "case_number": c.case_number,
                "title": c.title,
                "severity": c.severity,
                "status": c.status,
                "disposition": c.disposition,
                "host_name": c.host_name,
                "affected_user": c.affected_user,
                "is_active": c.slug == active_case.slug,
            }
        )

    return {
        "cases": tabs,
        "active_dossier": dossier,
        "tuning_rules": tuning,
        "invariants": [
            {
                "name": "Deterministic Forensics & De-Obfuscation",
                "detail": "Zero LLM dependency across RFC 5322 MIME parsing, UTF-16LE Base64/caret/backtick decoding, C2 jitter CV, and Shannon entropy.",
            },
            {
                "name": "RFC-Safe IOC Defanging",
                "detail": "External URLs, IPs, domains, and emails are defanged (hxxps://, [.]) in copy views and DFIR reports.",
            },
            {
                "name": "Unknown Intel Never Fakes Attribution",
                "detail": "Unindexed indicators grade 'unattributed_unknown' rather than fabricated as clean or attributed.",
            },
            {
                "name": "Containment Leaves Cases Open & Tuning Expires",
                "detail": "EDR isolation and domain blocks never auto-close cases; FP tuning rules strictly require bounded expiration.",
            },
            {
                "name": "SHA-256 Tamper-Evident Chain of Custody",
                "detail": "Every pinned evidence artifact hashes content + prev_chain_hash so DB tampering is caught immediately.",
            },
        ],
    }


def execute_containment_action(
    db: Session,
    *,
    slug: str,
    action_type: str,
    target: str,
    actor: str = "analyst.soc@acme.io",
) -> dict[str, Any]:
    case = db.get(InvestigationCase, slug)
    if not case:
        raise ValueError(f"Unknown case slug: {slug}")
    cli = synthesize_containment_cli(action_type, target)
    now_iso = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    # Invariant #4: Containment NEVER auto-closes the DFIR case!
    if case.status == "open":
        case.status = "contained"
        case.first_triaged_at = case.first_triaged_at or now_iso

    db.add(
        ResponseAction(
            case_slug=slug,
            action_type=action_type,
            target=target,
            vendor_cli=cli,
            executed_by=actor,
            executed_at=now_iso,
        )
    )
    pin_evidence_item(
        db,
        case_slug=slug,
        artifact_type="containment_action",
        label=f"Executed {action_type} on {target}",
        content_excerpt=cli,
        pinned_by=actor,
        note="Automated chain-of-custody log for SOC containment playbook",
        pinned_at=now_iso,
    )
    db.commit()
    return build_workbench_payload(db)


def update_case_disposition(
    db: Session,
    *,
    slug: str,
    status: str | None = None,
    disposition: str | None = None,
    analyst_notes: str | None = None,
) -> dict[str, Any]:
    case = db.get(InvestigationCase, slug)
    if not case:
        raise ValueError(f"Unknown case slug: {slug}")
    now_iso = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    if status is not None:
        if status not in VALID_STATUSES:
            raise ValueError(f"Invalid status '{status}'")
        if status == "closed" and (disposition or case.disposition) == "undetermined":
            raise ValueError("Cannot close a DFIR case while disposition is still 'undetermined'")
        case.status = status
        if status != "open" and not case.first_triaged_at:
            case.first_triaged_at = now_iso
        if status == "closed":
            case.closed_at = now_iso

    if disposition is not None:
        if disposition not in VALID_DISPOSITIONS:
            raise ValueError(f"Invalid disposition '{disposition}'")
        case.disposition = disposition
        if not case.first_triaged_at:
            case.first_triaged_at = now_iso

    if analyst_notes is not None:
        case.analyst_notes = analyst_notes.strip()

    db.commit()
    return build_workbench_payload(db)


def create_tuning_rule(
    db: Session,
    *,
    rule_id: str,
    scope_field: str,
    scope_value: str,
    justification: str,
    expires_in_days: int | None,
    created_by: str = "analyst.soc@acme.io",
) -> dict[str, Any]:
    allowed_fields = {"sender_domain", "process_path", "command_line", "query_domain"}
    if scope_field not in allowed_fields:
        raise ValueError(f"scope_field must be one of {sorted(allowed_fields)}")

    cleaned_val = scope_value.strip()
    if not cleaned_val or cleaned_val in {"*", ".*", "**"} or len(cleaned_val) < 3:
        raise ValueError("Unbounded wildcard or <3-char scope_value is prohibited in tuning rules")

    if not justification or len(justification.strip()) < 8:
        raise ValueError("False-positive tuning requires an audit justification (>= 8 chars)")

    # Invariant #4: Suppression rules strictly require a bounded expiration window (1..90 days)
    if expires_in_days is None or expires_in_days <= 0 or expires_in_days > 90:
        raise ValueError("Tuning rule expiration is required and must be between 1 and 90 days")

    now = datetime.now(UTC)
    exp = now + timedelta(days=expires_in_days)
    db.add(
        TuningRule(
            rule_id=rule_id,
            scope_field=scope_field,
            scope_value=cleaned_val,
            justification=justification.strip(),
            created_by=created_by,
            created_at=now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            expires_at=exp.strftime("%Y-%m-%dT%H:%M:%SZ"),
        )
    )
    db.commit()
    return build_workbench_payload(db)


def delete_tuning_rule(db: Session, rule_db_id: int) -> dict[str, Any]:
    row = db.get(TuningRule, rule_db_id)
    if row:
        db.delete(row)
        db.commit()
    return build_workbench_payload(db)


def ingest_custom_case(
    db: Session,
    *,
    title: str,
    host_name: str,
    affected_user: str,
    raw_eml: str = "",
    edr_payload: str | list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    if not raw_eml.strip() and not edr_payload:
        raise ValueError("Provide at least a raw .eml message or Sysmon/EDR JSON events")

    events: list[dict[str, Any]] = []
    if isinstance(edr_payload, list):
        events = edr_payload
    elif isinstance(edr_payload, str) and edr_payload.strip():
        txt = edr_payload.strip()
        if txt.startswith("["):
            events = json.loads(txt)
        else:
            events = [json.loads(line) for line in txt.splitlines() if line.strip()]

    existing_count = len(list(db.scalars(select(InvestigationCase.slug))))
    case_num = f"CASE-2026-{401 + existing_count}"
    slug = f"custom_case_{401 + existing_count}"
    now_iso = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    for c in db.scalars(select(InvestigationCase)):
        c.is_active = False

    new_case = InvestigationCase(
        slug=slug,
        case_number=case_num,
        title=title.strip() or f"Analyst Imported Investigation ({case_num})",
        summary="Analyst-ingested raw .eml and/or Sysmon endpoint telemetry.",
        severity="high",
        status="open",
        disposition="undetermined",
        analyst_notes="",
        host_name=host_name.strip() or "WKSTN-CUSTOM-01",
        host_ip="10.24.99.10",
        affected_user=affected_user.strip() or "ACME\\analyst.import",
        raw_eml=raw_eml,
        edr_events_json=json.dumps(events),
        opened_at=now_iso,
        is_active=True,
    )
    db.add(new_case)
    db.commit()
    return build_workbench_payload(db)


def list_rules_with_status(db: Session) -> list[dict[str, Any]]:
    bootstrap_cases(db)
    rules = load_all_rules()
    en_map = {t.rule_id: t.enabled for t in db.scalars(select(RuleToggle))}
    cases = list(db.scalars(select(InvestigationCase)))
    tuning = _get_active_tuning_dicts(db)

    hit_counts: dict[str, int] = {r.id: 0 for r in rules}
    for c in cases:
        dossier = build_case_dossier(
            db, c, rules_cache=rules, enabled_map=en_map, tuning_rules=tuning
        )
        for d in dossier["detections"]:
            if not d["suppressed"]:
                hit_counts[d["rule_id"]] = hit_counts.get(d["rule_id"], 0) + 1

    out: list[dict[str, Any]] = []
    for r in rules:
        out.append(
            {
                "id": r.id,
                "name": r.name,
                "description": r.description,
                "severity": r.severity,
                "log_source": r.log_source,
                "enabled": en_map.get(r.id, r.enabled_by_default),
                "enabled_by_default": r.enabled_by_default,
                "mitre_attack": r.mitre_attack.model_dump(),
                "rationale": r.rationale,
                "false_positives": r.false_positives,
                "response_steps": r.response_steps,
                "raw_yaml": r.raw_yaml,
                "sigma_yaml": transpile_rule_to_sigma(r),
                "triggered_cases": hit_counts.get(r.id, 0),
            }
        )
    return out


def toggle_rule(db: Session, rule_id: str, enabled: bool) -> dict[str, Any]:
    rules = {r.id: r for r in load_all_rules()}
    if rule_id not in rules:
        raise ValueError(f"Unknown rule ID: {rule_id}")
    row = db.get(RuleToggle, rule_id)
    if row:
        row.enabled = enabled
    else:
        db.add(RuleToggle(rule_id=rule_id, enabled=enabled))
    db.commit()
    return {
        "rule_id": rule_id,
        "enabled": enabled,
        "workbench": build_workbench_payload(db),
    }


def export_case_package(db: Session, slug: str) -> dict[str, Any]:
    bootstrap_cases(db)
    case = db.get(InvestigationCase, slug)
    if not case:
        raise ValueError(f"Unknown case slug: {slug}")
    dossier = build_case_dossier(db, case)
    now_iso = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "filename_base": f"{case.case_number.lower()}-{case.slug}",
        "generated_at": now_iso,
        "postmortem_markdown": build_dfir_postmortem_markdown(dossier),
        "stix_bundle": build_stix_bundle(dossier),
    }
