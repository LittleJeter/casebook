# Casebook

[![CI](https://github.com/LittleJeter/casebook/actions/workflows/ci.yml/badge.svg)](https://github.com/LittleJeter/casebook/actions/workflows/ci.yml)

**Phishing, EDR process-tree, and DFIR case workbench for Tier 1–2 Security Analysts — dissects raw RFC 5322 `.eml` lures, builds parent-child Sysmon process execution trees with deterministic PowerShell/LOLBin de-obfuscation, scores C2 beacon periodicity and DNS Shannon entropy, defangs and enriches IOCs, and exports SHA-256 chain-of-custody post-mortems and STIX 2.1 bundles.**

Most entry-to-mid SOC tools isolate phishing email headers from endpoint process telemetry and network C2 logs—forcing analysts to pivot across three disconnected consoles while manually decoding Base64 PowerShell and defanging URLs. **Casebook** unifies the full blue-team investigation lifecycle on a single 3-pane Forensic Triptych desk:

- **Dissects raw RFC 5322 `.eml` phishing lures.** Parses `Received:` transit hops, `Authentication-Results` (`SPF`, `DKIM`, `DMARC`), `From` vs. `Reply-To` / `Return-Path` spoofing, Levenshtein & punycode lookalike domains, deceptive HTML anchor `href` mismatches, and attachment SHA-256 hashes.
- **Reconstructs Sysmon / EDR process lineage & de-obfuscates scripts deterministically.** Links `ProcessGuid` → `ParentProcessGuid` trees (`OUTLOOK.EXE` → `WINWORD.EXE` → `cmd.exe` → `powershell.exe -enc ...`), automatically decoding `UTF-16LE` / `UTF-8` Base64 payloads, stripping caret (`^`) and backtick (`` ` ``) evasion, and classifying LOLBins (`rundll32`, `mshta`, `certutil`, `schtasks`, `reg`).
- **Scores outbound C2 beaconing & DNS tunneling mathematically.** Calculates connection inter-arrival mean and Coefficient of Variation ($CV = \sigma / \mu$) to spot low-jitter periodic C2 callbacks alongside DNS subdomain Shannon character entropy ($H$ bits/char) for DGA / exfiltration detection.
- **Evaluates 10 YAML SOC Detection-as-Code rules with Sigma export.** Ships `CB-DET-001`..`CB-DET-010` mapped to MITRE ATT&CK Enterprise, validated against positive and negative test fixtures in CI.
- **Provides IP Ownership (WHOIS/ASN/CIDR) intelligence, Fleet Blast-Radius checks, SOC `MTTD`/`MTTC` SLA timelines, and a Quick-Decode Scratchpad.** Enriches external IPs and mail hops with organization owner, ASN, CIDR block, country/city, and plain-English analyst takeaways; checks whether other employee mailboxes or workstations were hit across the fleet; tracks start-to-finish incident timelines against `MTTD`/`MTTC` SLA targets; and unscrambles ad-hoc Base64 / URL-encoded / obfuscated snippets on demand.
- **Enforces SHA-256 Chain of Custody, safe IOC defanging, expiring FP tuning & STIX 2.1 export.** Pins artifacts into a tamper-evident SHA-256 evidence locker, generates prioritized Analyst Action Playbooks (`Why` rationale + common analyst pitfalls to avoid) without auto-closing cases, enforces expiration windows on false-positive tuning rules, and exports **Markdown DFIR Post-Mortems** and **STIX 2.1 JSON Indicator Bundles**.

---

## Invariants enforced in code

| Invariant | How it's enforced |
|---|---|
| **Deterministic forensics & de-obfuscation** | `.eml` MIME parsing, Base64 (`UTF-16LE`/`UTF-8`) & caret/backtick decoding, `ProcessGuid` tree construction, C2 $CV$ periodicity, Shannon entropy, and YAML detection evaluation run with zero LLM dependency. |
| **Safe IOC defanging by default** | External URLs, domains, IPs, and emails in analyst copy views and post-mortem exports are RFC-defanged (`hxxps://`, `[.]`, `[@]`) to prevent accidental live detonation. |
| **Unknown intel never fakes attribution** | Indicators absent from the threat-intel catalog grade `unattributed_unknown` (with local behavioral signals surfaced separately) rather than fabricated as clean or attributed. |
| **Containment never auto-closes cases & tuning requires expiry** | Host isolation, hash bans, and sender blocks append immutable response logs while keeping the DFIR case open until human disposition; false-positive suppression rules reject missing or unbounded expiration dates. |
| **Tamper-evident SHA-256 chain of custody** | Every pinned evidence artifact stores a canonical `SHA-256` content digest linked to previous locker entries so `/api/v1/cases/{slug}/verify-custody` detects out-of-band DB mutation. |

---

## Architecture

```mermaid
flowchart LR
    EML["Raw RFC 5322 .eml\n(Headers · HTML · Attachments)"] --> MIME["Phishing & MIME Dissector\n(SPF/DKIM/DMARC · Homographs)"]
    EDR["Sysmon / EDR JSON\n(EventID 1 · 3 · 11 · 13 · 22)"] --> TREE["Process-Lineage Tree &\nPowerShell / LOLBin De-Obfuscator"]
    EDR --> NET["C2 Beacon Jitter (CV) &\nDNS Shannon Entropy"]
    MIME & TREE & NET --> DAC["10 YAML SOC Rules (CB-DET-001..010)\n+ Defanged IOC Enricher"]
    DAC <--> UI["Document Case-Tabs + 3-Pane Forensic Triptych\n+ SHA-256 Locker & STIX 2.1 Export"]
```

---

## Quickstart (Docker Compose — Isolated)

```bash
docker compose up --build
```

- **Casebook Forensic Desk:** http://localhost:3030
- **OpenAPI Docs:** http://localhost:8030/docs

### Local Verification

```bash
cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
python -m app.detections.validate_rules
pytest -v
ruff check app tests
```

---

## What has not been exercised

- **Live CrowdStrike Falcon / Microsoft Defender / Exchange Online API mutation:** Containment playbooks synthesize exact vendor CLI / REST commands and record local quarantine state rather than isolating live production endpoints.
- **Kernel-level memory dump (`.dmp`) / Volatility carving:** Endpoint forensics operates on structured Sysmon / EDR process, file, registry, network, and DNS telemetry rather than raw RAM images.
- **External commercial Threat-Intel feed polling:** IOC enrichment runs deterministically offline against a curated Passive-DNS / Threat-Intel dataset so tests and demos require zero API keys.
