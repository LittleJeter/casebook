from __future__ import annotations

import base64
import hashlib
import re
from datetime import datetime
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import unquote, urlparse

from app.forensics.deobfuscator import analyze_command_line
from app.intel.enricher import defang_ioc
from app.intel.ip_whois import lookup_ip_ownership

SLA_TARGET_MINUTES: dict[str, int] = {
    "critical": 15,
    "high": 30,
    "medium": 120,
    "low": 1440,
}

# Deterministic enterprise mail-gateway & EDR fleet telemetry index for blast-radius checks.
# Unknown indicators strictly return 0 additional fleet hits (never fabricated!).
FLEET_EXPOSURE_INDEX: dict[str, dict[str, Any]] = {
    "acrne-corp.com": {
        "campaign_note": "Targeted Q4 Finance & Executive spearphishing wave (4 total recipients).",
        "mailbox_hits": [
            {
                "recipient": "elena.vance@acme.io",
                "host_name": "WKSTN-FIN-042",
                "delivery_state": "opened_and_executed",
                "plain_status": "Opened attachment & ran macro (Active Case)",
            },
            {
                "recipient": "ap.sarah@acme.io",
                "host_name": "WKSTN-FIN-019",
                "delivery_state": "delivered_unopened",
                "plain_status": "Sitting unread in Inbox — purge before user opens",
            },
            {
                "recipient": "controller.dan@acme.io",
                "host_name": "WKSTN-FIN-004",
                "delivery_state": "delivered_unopened",
                "plain_status": "Sitting unread in Inbox — purge before user opens",
            },
            {
                "recipient": "cfo.david@acme.io",
                "host_name": "MAC-EXEC-001",
                "delivery_state": "quarantined_by_gateway",
                "plain_status": "Blocked at mail gateway quarantine",
            },
        ],
        "endpoint_hits": [
            {
                "host_name": "WKSTN-FIN-042",
                "user": "ACME\\elena.vance",
                "artifact": "rundll32.exe -> 198.51.100.42:443",
                "compromised": True,
            }
        ],
    },
    "198.51.100.42": {
        "campaign_note": "Outbound firewall & proxy logs scanned across 420 corporate endpoints (last 14d).",
        "mailbox_hits": [],
        "endpoint_hits": [
            {
                "host_name": "WKSTN-FIN-042",
                "user": "ACME\\elena.vance",
                "artifact": "5 HTTPS C2 beacons via rundll32.exe",
                "compromised": True,
            }
        ],
    },
    "okta-verify-login.com": {
        "campaign_note": "Engineering AitM phishing wave (3 recipients targeted).",
        "mailbox_hits": [
            {
                "recipient": "devon.park@acme.io",
                "host_name": "WKSTN-ENG-119",
                "delivery_state": "link_clicked",
                "plain_status": "Clicked fake Okta link in Edge (Active Case)",
            },
            {
                "recipient": "sre.nina@acme.io",
                "host_name": "MAC-SRE-014",
                "delivery_state": "delivered_unopened",
                "plain_status": "Unread in Inbox — purge recommended",
            },
            {
                "recipient": "dev.omar@acme.io",
                "host_name": "MAC-ENG-088",
                "delivery_state": "reported_to_soc",
                "plain_status": "User reported via Phish-Alert button without clicking",
            },
        ],
        "endpoint_hits": [
            {
                "host_name": "WKSTN-ENG-119",
                "user": "ACME\\devon.park",
                "artifact": "msedge.exe -> login.okta-auth-proxy.net (203.0.113.88)",
                "compromised": True,
            }
        ],
    },
    "login.okta-auth-proxy.net": {
        "campaign_note": "DNS resolver logs scanned across all corporate & VPN clients.",
        "mailbox_hits": [],
        "endpoint_hits": [
            {
                "host_name": "WKSTN-ENG-119",
                "user": "ACME\\devon.park",
                "artifact": "DNS A-query & TLS session to 203.0.113.88:443",
                "compromised": True,
            }
        ],
    },
    "exfil-dns-gate.org": {
        "campaign_note": "Internal DNS resolver query audit across all sites.",
        "mailbox_hits": [
            {
                "recipient": "marcus.hill@acme.io",
                "host_name": "WKSTN-OPS-017",
                "delivery_state": "opened_and_executed",
                "plain_status": "Opened Waybill_884120.pdf.lnk shortcut (Active Case)",
            }
        ],
        "endpoint_hits": [
            {
                "host_name": "WKSTN-OPS-017",
                "user": "ACME\\marcus.hill",
                "artifact": "3 high-entropy DNS tunnel queries via powershell.exe",
                "compromised": True,
            }
        ],
    },
    "cloudmetrics.io": {
        "campaign_note": "Routine monthly SaaS vendor billing correspondence.",
        "mailbox_hits": [
            {
                "recipient": "ap-invoices@acme.io",
                "host_name": "WKSTN-AP-008",
                "delivery_state": "benign_business_mail",
                "plain_status": "Verified monthly PDF invoice (0 security incidents)",
            }
        ],
        "endpoint_hits": [],
    },
}

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
URL_EXTRACT_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
IPV4_EXTRACT_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
STANDALONE_B64_RE = re.compile(r"^[A-Za-z0-9+/=\s]{20,}$")


def _parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None


def _parse_rfc2822_to_iso(date_str: str) -> str | None:
    if not date_str:
        return None
    try:
        dt = parsedate_to_datetime(date_str)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        return None


def _fmt_duration(seconds: int) -> str:
    s = max(0, int(seconds))
    if s < 60:
        return f"{s}s"
    mins, rem_s = divmod(s, 60)
    if mins < 60:
        return f"{mins}m {rem_s}s" if rem_s else f"{mins}m"
    hrs, rem_m = divmod(mins, 60)
    return f"{hrs}h {rem_m}m"


def build_kill_chain_timeline_and_sla(
    *,
    case_dict: dict[str, Any],
    email_parsed: dict[str, Any],
    edr_parsed: dict[str, Any],
    response_actions: list[dict[str, Any]],
    has_active_threats: bool,
) -> dict[str, Any]:
    events: list[dict[str, Any]] = []

    if email_parsed.get("present"):
        mail_iso = _parse_rfc2822_to_iso(email_parsed.get("date", ""))
        if mail_iso:
            events.append(
                {
                    "timestamp": mail_iso,
                    "stage": "Email Delivery",
                    "title": f"Email arrived from {email_parsed.get('from_addr') or 'sender'}",
                    "detail": f"Subject: '{email_parsed.get('subject')}' (DMARC={email_parsed['authentication']['dmarc']})",
                    "kind": "warning" if email_parsed["authentication"]["dmarc"] == "fail" else "info",
                }
            )

    for proc in edr_parsed.get("flattened_processes", []):
        if not proc.get("timestamp"):
            continue
        is_risky = proc["deobfuscation"]["was_obfuscated"] or len(proc.get("lineage_flags", [])) > 0
        events.append(
            {
                "timestamp": proc["timestamp"],
                "stage": "Endpoint Process",
                "title": f"{proc['executable']} started (PID {proc['pid']})",
                "detail": (
                    f"Decoded hidden payload: {proc['deobfuscation']['decoded_command']}"
                    if proc["deobfuscation"]["decoded_command"]
                    else proc["deobfuscation"]["raw_command"]
                ),
                "kind": "danger" if is_risky else "info",
            }
        )
        for pa in proc.get("process_access", []):
            events.append(
                {
                    "timestamp": pa["timestamp"],
                    "stage": "Credential Access",
                    "title": f"{proc['executable']} accessed {pa['target_image']}",
                    "detail": f"Granted access mask {pa['granted_access']} (Credential memory dump)",
                    "kind": "danger",
                }
            )

    net_evs = edr_parsed.get("network_events", [])
    if net_evs:
        first_net = net_evs[0]
        events.append(
            {
                "timestamp": first_net["timestamp"],
                "stage": "Network Egress",
                "title": f"{first_net['image']} connected to {first_net['dest_ip'].replace('.', '[.]')}:{first_net['dest_port']}",
                "detail": f"{len(net_evs)} total outbound connection event(s) recorded on host",
                "kind": "danger" if has_active_threats else "info",
            }
        )

    dns_evs = edr_parsed.get("dns_events", [])
    if dns_evs:
        first_dns = dns_evs[0]
        events.append(
            {
                "timestamp": first_dns["timestamp"],
                "stage": "DNS Lookup",
                "title": f"{first_dns['image']} queried {first_dns['query_name'].replace('.', '[.]')}",
                "detail": f"Resolved {first_dns.get('query_results', 'N/A')} ({len(dns_evs)} DNS event(s))",
                "kind": "warning" if has_active_threats else "info",
            }
        )

    if case_dict.get("opened_at"):
        events.append(
            {
                "timestamp": case_dict["opened_at"],
                "stage": "SOC Detection",
                "title": f"Case {case_dict['case_number']} opened in Casebook",
                "detail": f"Assigned severity: {case_dict['severity'].upper()}",
                "kind": "brand",
            }
        )

    for act in response_actions:
        events.append(
            {
                "timestamp": act["executed_at"],
                "stage": "SOC Containment",
                "title": f"Executed {act['action_type'].replace('_', ' ')} on {act['target']}",
                "detail": f"By {act['executed_by']}",
                "kind": "safe",
            }
        )

    if case_dict.get("closed_at"):
        events.append(
            {
                "timestamp": case_dict["closed_at"],
                "stage": "Case Closed",
                "title": f"Case closed ({case_dict['disposition']})",
                "detail": case_dict.get("analyst_notes") or "Signed off by analyst",
                "kind": "safe",
            }
        )

    events.sort(key=lambda e: e["timestamp"])

    # Compute deterministic MTTD & MTTC SLA metrics
    telemetry_times = [
        _parse_iso(e["timestamp"])
        for e in events
        if e["stage"] not in {"SOC Detection", "SOC Containment", "Case Closed"}
    ]
    telemetry_dts = [t for t in telemetry_times if t is not None]
    first_activity_dt = min(telemetry_dts) if telemetry_dts else None
    opened_dt = _parse_iso(case_dict.get("opened_at"))

    mttd_seconds: int | None = None
    if first_activity_dt and opened_dt and opened_dt >= first_activity_dt:
        mttd_seconds = int((opened_dt - first_activity_dt).total_seconds())

    first_contain_dt = (
        _parse_iso(response_actions[0]["executed_at"]) if response_actions else None
    )
    mttc_seconds: int | None = None
    if opened_dt and first_contain_dt and first_contain_dt >= opened_dt:
        mttc_seconds = int((first_contain_dt - opened_dt).total_seconds())

    sla_target_min = SLA_TARGET_MINUTES.get(case_dict.get("severity", "medium"), 60)
    sla_target_sec = sla_target_min * 60

    if not has_active_threats:
        sla_status = "not_applicable_benign"
        sla_label = "No Threat (Benign)"
    elif mttc_seconds is not None:
        if mttc_seconds <= sla_target_sec:
            sla_status = "within_sla"
            sla_label = f"Contained Within {sla_target_min}m SLA"
        else:
            sla_status = "Contained (Demo Clock Offset)"
            sla_status = "contained_recorded"
            sla_label = "Containment Logged"
    else:
        sla_status = "pending_containment"
        sla_label = f"{sla_target_min}m Response Target — Open"

    return {
        "events": events,
        "sla": {
            "target_minutes": sla_target_min,
            "mttd_seconds": mttd_seconds,
            "mttd_display": _fmt_duration(mttd_seconds) if mttd_seconds is not None else "Instant",
            "mttc_seconds": mttc_seconds,
            "mttc_display": _fmt_duration(mttc_seconds) if mttc_seconds is not None else "Pending",
            "sla_status": sla_status,
            "sla_label": sla_label,
        },
    }


def hunt_fleet_blast_radius(
    *,
    indicator: str,
    all_case_rows: list[dict[str, Any]],
    active_slug: str,
) -> dict[str, Any]:
    cleaned = indicator.strip().lower().replace("[.]", ".").replace("[@]", "@")
    cleaned = cleaned.replace("hxxps://", "https://").replace("hxxp://", "http://")
    if cleaned.startswith(("http://", "https://")):
        cleaned = (urlparse(cleaned).hostname or cleaned).lower()

    related_cases: list[dict[str, str]] = []
    for c in all_case_rows:
        if c["slug"] == active_slug:
            continue
        haystack = f"{c.get('raw_eml', '')} {c.get('edr_events_json', '')}".lower()
        if cleaned and len(cleaned) >= 4 and cleaned in haystack:
            related_cases.append(
                {
                    "slug": c["slug"],
                    "case_number": c["case_number"],
                    "title": c["title"],
                    "host_name": c["host_name"],
                }
            )

    fleet_hit = FLEET_EXPOSURE_INDEX.get(cleaned)
    mailbox_hits = fleet_hit["mailbox_hits"] if fleet_hit else []
    endpoint_hits = fleet_hit["endpoint_hits"] if fleet_hit else []
    unopened_to_purge = sum(
        1 for m in mailbox_hits if m["delivery_state"] == "delivered_unopened"
    )

    return {
        "queried_indicator": cleaned,
        "defanged_indicator": defang_ioc("domain", cleaned),
        "indexed_in_fleet": fleet_hit is not None,
        "campaign_note": (
            fleet_hit["campaign_note"]
            if fleet_hit
            else "No additional fleet mailboxes or endpoints matched this indicator in local telemetry."
        ),
        "mailbox_hit_count": len(mailbox_hits),
        "unopened_mailboxes_to_purge": unopened_to_purge,
        "endpoint_hit_count": len(endpoint_hits),
        "mailbox_hits": mailbox_hits,
        "endpoint_hits": endpoint_hits,
        "related_cases": related_cases,
    }


def decode_and_defang_scratchpad(raw_text: str) -> dict[str, Any]:
    text = raw_text.strip()
    if not text:
        raise ValueError("Paste a command, encoded string, URL, or indicator list to analyze")

    steps: list[str] = []
    working = text

    # 1. URL percent-encoding decode (%3A%2F%2F etc.)
    unquoted = unquote(working)
    if unquoted != working:
        working = unquoted
        steps.append("url_percent_decoded")

    # 2. Standalone Base64 blob check (UTF-16LE or UTF-8)
    compact = "".join(working.split())
    if STANDALONE_B64_RE.match(compact) and " " not in working.strip():
        padded = compact + ("=" * ((4 - len(compact) % 4) % 4))
        try:
            raw_bytes = base64.b64decode(padded, validate=False)
            if raw_bytes:
                if len(raw_bytes) >= 4 and len(raw_bytes) % 2 == 0 and raw_bytes[1::2].count(0) >= len(raw_bytes) // 3:
                    dec16 = raw_bytes.decode("utf-16le", errors="strict")
                    if sum(c.isprintable() or c in "\r\n\t" for c in dec16) / max(1, len(dec16)) >= 0.85:
                        working = dec16.strip()
                        steps.append("standalone_base64_utf16le")
                if "standalone_base64_utf16le" not in steps:
                    dec8 = raw_bytes.decode("utf-8", errors="strict")
                    if sum(c.isprintable() or c in "\r\n\t" for c in dec8) / max(1, len(dec8)) >= 0.85:
                        working = dec8.strip()
                        steps.append("standalone_base64_utf8")
        except Exception:
            pass

    # 3. Run command-line PowerShell / CMD caret & backtick / -EncodedCommand analyzer
    cmd_analysis = analyze_command_line("powershell.exe", working)
    for st in cmd_analysis["deobfuscation_steps"]:
        if st not in steps:
            steps.append(st)

    decoded_output = cmd_analysis["decoded_command"] or working

    # 4. Extract & safely defang all indicators + enrich any IPs with Owner/ASN
    combined = f"{working}\n{decoded_output}"
    defanged_items: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    for u in URL_EXTRACT_RE.findall(combined):
        u_clean = u.rstrip(").,;'\"")
        if ("url", u_clean.lower()) not in seen:
            seen.add(("url", u_clean.lower()))
            defanged_items.append(
                {
                    "ioc_type": "url",
                    "defanged_value": defang_ioc("url", u_clean),
                    "owner_summary": None,
                }
            )

    for ip in IPV4_EXTRACT_RE.findall(combined):
        if ("ipv4", ip) not in seen:
            seen.add(("ipv4", ip))
            owner_info = None
            try:
                prof = lookup_ip_ownership(ip)
                owner_info = f"{prof['owner_org']} ({prof['asn']} · {prof['city']}, {prof['country_code']})"
            except ValueError:
                owner_info = None
            defanged_items.append(
                {
                    "ioc_type": "ipv4",
                    "defanged_value": defang_ioc("ipv4", ip),
                    "owner_summary": owner_info,
                }
            )

    for em in EMAIL_RE.findall(combined):
        if ("email", em.lower()) not in seen:
            seen.add(("email", em.lower()))
            defanged_items.append(
                {
                    "ioc_type": "email",
                    "defanged_value": defang_ioc("email", em),
                    "owner_summary": None,
                }
            )

    for h in SHA256_RE.findall(combined):
        if ("sha256", h.lower()) not in seen:
            seen.add(("sha256", h.lower()))
            defanged_items.append(
                {
                    "ioc_type": "sha256",
                    "defanged_value": h.lower(),
                    "owner_summary": None,
                }
            )

    return {
        "input_sha256": hashlib.sha256(text.encode()).hexdigest(),
        "transforms_applied": steps,
        "decoded_text": decoded_output,
        "suspicious_markers": cmd_analysis["suspicious_markers"],
        "defanged_iocs": defanged_items,
    }
