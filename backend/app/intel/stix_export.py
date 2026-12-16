from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from app.intel.enricher import defang_ioc

CASEBOOK_NAMESPACE = uuid.UUID("7f3b9c42-6a18-4d93-91f2-c3a8d10e54b1")


def _stix_id(stix_type: str, seed: str) -> str:
    return f"{stix_type}--{uuid.uuid5(CASEBOOK_NAMESPACE, f'{stix_type}:{seed}')}"


def _stix_pattern(ioc: dict[str, Any]) -> str:
    val = ioc["raw_value"].replace("'", "\\'")
    kind = ioc["ioc_type"]
    if kind == "ipv4":
        return f"[ipv4-addr:value = '{val}']"
    if kind == "domain":
        return f"[domain-name:value = '{val}']"
    if kind == "url":
        return f"[url:value = '{val}']"
    if kind == "email":
        return f"[email-addr:value = '{val}']"
    return f"[file:hashes.'SHA-256' = '{val.lower()}']"


def build_stix_bundle(dossier: dict[str, Any]) -> dict[str, Any]:
    case = dossier["case"]
    now_iso = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    identity_id = _stix_id("identity", "casebook-soc-workbench")

    objects: list[dict[str, Any]] = [
        {
            "type": "identity",
            "spec_version": "2.1",
            "id": identity_id,
            "created": now_iso,
            "modified": now_iso,
            "name": "Casebook DFIR & Threat Intelligence Desk",
            "identity_class": "organization",
        }
    ]

    object_refs: list[str] = [identity_id]

    for ioc in dossier["iocs"]:
        if ioc["verdict"] == "benign_known":
            continue
        ind_id = _stix_id("indicator", f"{case['slug']}:{ioc['ioc_type']}:{ioc['raw_value']}")
        object_refs.append(ind_id)
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": ind_id,
                "created": now_iso,
                "modified": now_iso,
                "created_by_ref": identity_id,
                "name": f"{ioc['ioc_type'].upper()} Indicator: {ioc['defanged_value']}",
                "description": f"{ioc['local_context']} | Verdict: {ioc['verdict']} ({ioc['threat_family']})",
                "indicator_types": [
                    "malicious-activity" if ioc["verdict"] == "malicious" else "anomalous-activity"
                ],
                "pattern": _stix_pattern(ioc),
                "pattern_type": "stix",
                "valid_from": case["opened_at"],
                "confidence": ioc["confidence"],
            }
        )

    for hit in dossier["detections"]:
        ap_id = _stix_id("attack-pattern", f"{hit['rule_id']}:{hit['mitre_technique']}")
        if ap_id not in object_refs:
            object_refs.append(ap_id)
            objects.append(
                {
                    "type": "attack-pattern",
                    "spec_version": "2.1",
                    "id": ap_id,
                    "created": now_iso,
                    "modified": now_iso,
                    "name": f"{hit['mitre_technique']} — {hit['rule_name']}",
                    "description": hit["evidence"],
                    "external_references": [
                        {
                            "source_name": "mitre-attack",
                            "external_id": hit["mitre_technique"],
                        }
                    ],
                }
            )

    report_id = _stix_id("report", case["slug"])
    objects.append(
        {
            "type": "report",
            "spec_version": "2.1",
            "id": report_id,
            "created": now_iso,
            "modified": now_iso,
            "created_by_ref": identity_id,
            "name": f"{case['case_number']}: {case['title']}",
            "description": case["summary"],
            "published": now_iso,
            "report_types": ["incident"],
            "object_refs": object_refs,
        }
    )

    return {
        "type": "bundle",
        "id": _stix_id("bundle", f"{case['slug']}:{now_iso}"),
        "objects": objects,
    }


def build_dfir_postmortem_markdown(dossier: dict[str, Any]) -> str:
    case = dossier["case"]
    eml = dossier["email"]
    edr = dossier["edr"]
    net = dossier["network"]
    custody = dossier["custody_status"]

    lines = [
        f"# DFIR Post-Mortem & Incident Dossier — {case['case_number']}",
        "",
        f"**Title:** {case['title']}  ",
        f"**Severity:** `{case['severity'].upper()}` | **Case Status:** `{case['status'].upper()}` | **Analyst Disposition:** `{case['disposition']}`  ",
        f"**Affected Endpoint:** `{case['host_name']}` (`{case['host_ip']}`) | **User:** `{case['affected_user']}`  ",
        f"**Chain-of-Custody Integrity:** `{'VERIFIED' if custody['valid'] else 'BROKEN'}` ({custody['entry_count']} SHA-256 linked evidence blocks)",
        "",
        "## 1. Executive Summary",
        case["summary"],
        "",
    ]

    if case["analyst_notes"]:
        lines.extend(["**Analyst Investigation Notes:**", f"> {case['analyst_notes']}", ""])

    if eml.get("present"):
        defanged_from = defang_ioc("email", eml["from_addr"]) if eml["from_addr"] else "N/A"
        defanged_reply = defang_ioc("email", eml["reply_to_addr"]) if eml["reply_to_addr"] else "None"
        lines.extend(
            [
                "## 2. Phishing & RFC 5322 MIME Analysis",
                f"- **Subject:** `{eml['subject']}`",
                f"- **From (Defanged):** `{defanged_from}` | **Reply-To:** `{defanged_reply}`",
                f"- **Authentication-Results:** `SPF={eml['authentication']['spf']}` · `DKIM={eml['authentication']['dkim']}` · `DMARC={eml['authentication']['dmarc']}`",
                f"- **Raw .eml SHA-256:** `{eml['raw_sha256']}`",
            ]
        )
        for sig in eml.get("phishing_signals", []):
            lines.append(f"- **[{sig['severity'].upper()}] `{sig['code']}`**: {sig['detail']}")
        lines.append("")

    lines.append("## 3. Endpoint Process Lineage & De-Obfuscated Commands")
    for proc in edr.get("flattened_processes", []):
        indent = "  " * int(proc["depth"])
        deob = proc["deobfuscation"]
        lines.append(
            f"{indent}- **`{proc['executable']}`** (PID `{proc['pid']}`) — `{deob['raw_command']}`"
        )
        if deob.get("decoded_command"):
            safe_decoded = deob["decoded_command"].replace("https://", "hxxps://").replace("http://", "hxxp://")
            lines.append(f"{indent}  - *Decoded Payload:* `{safe_decoded}`")
    lines.append("")

    lines.append("## 4. Network Beaconing & DNS Entropy Telemetry")
    for b in net.get("beacons", []):
        lines.append(
            f"- **Destination `{defang_ioc('ipv4', b['dest_ip'])}:{b['dest_port']}`** via `{b['process_image']}` — "
            f"`{b['callback_count']}` callbacks, mean interval `{b['mean_interval_seconds']}s`, jitter `CV={b['jitter_cv']}` "
            f"({'PERIODIC C2 BEACON' if b['is_periodic_beacon'] else 'non-periodic'})"
        )
    for d in net.get("dns_analysis", []):
        lines.append(
            f"- **DNS Base `{defang_ioc('domain', d['base_domain'])}`** — `{d['query_count']}` queries, "
            f"max Shannon entropy `{d['max_entropy']} bits/char` "
            f"({'HIGH-ENTROPY DNS TUNNEL' if d['is_tunnel_or_dga'] else 'normal entropy'})"
        )
    lines.append("")

    lines.extend(
        [
            "## 5. Defanged Indicators of Compromise (IOCs)",
            "| Type | Defanged Indicator | Intel Verdict | Attribution / Context |",
            "|---|---|---|---|",
        ]
    )
    for ioc in dossier["iocs"]:
        owner_suffix = ""
        if ioc.get("ip_profile"):
            ipp = ioc["ip_profile"]
            owner_suffix = f" [Owner: {ipp['owner_org']} · {ipp['asn']} · {ipp['city']}, {ipp['country_code']}]"
        lines.append(
            f"| `{ioc['ioc_type']}` | `{ioc['defanged_value']}` | `{ioc['verdict']}` | {ioc['threat_family']}{owner_suffix} — {ioc['local_context']} |"
        )
    lines.append("")

    lines.extend(
        [
            "## 6. MITRE ATT&CK Detection Hits",
            "| Rule ID | Severity | MITRE | Rule Name | Forensic Evidence |",
            "|---|---|---|---|---|",
        ]
    )
    for hit in dossier["detections"]:
        lines.append(
            f"| `{hit['rule_id']}` | `{hit['severity']}` | `{hit['mitre_technique']}` | {hit['rule_name']} | {hit['evidence']} |"
        )
    lines.append("")

    lines.append("## 7. Chain-of-Custody Evidence Locker & Containment Log")
    for item in dossier["evidence_locker"]:
        lines.append(
            f"- **Block #{item['seq']} (`{item['artifact_type']}`)** — {item['label']} | Artifact SHA-256: `{item['sha256_digest'][:16]}…` | Chain Hash: `{item['chain_hash'][:16]}…`"
        )
    for act in dossier["response_actions"]:
        lines.append(
            f"- **Containment (`{act['action_type']}`)** on `{defang_ioc('domain', act['target'])}` at `{act['executed_at']}` by `{act['executed_by']}`"
        )

    return "\n".join(lines) + "\n"
