from __future__ import annotations

import base64
import re
from typing import Any

LOLBIN_CATALOG: dict[str, dict[str, str]] = {
    "powershell.exe": {"mitre_id": "T1059.001", "technique": "PowerShell Interpreter"},
    "pwsh.exe": {"mitre_id": "T1059.001", "technique": "PowerShell Core Interpreter"},
    "cmd.exe": {"mitre_id": "T1059.003", "technique": "Windows Command Shell"},
    "mshta.exe": {"mitre_id": "T1218.005", "technique": "Mshta System Binary Proxy"},
    "rundll32.exe": {"mitre_id": "T1218.011", "technique": "Rundll32 System Binary Proxy"},
    "regsvr32.exe": {"mitre_id": "T1218.010", "technique": "Regsvr32 Squiblydoo Proxy"},
    "certutil.exe": {"mitre_id": "T1140", "technique": "Certutil Ingress / Decode"},
    "schtasks.exe": {"mitre_id": "T1053.005", "technique": "Scheduled Task Persistence"},
    "reg.exe": {"mitre_id": "T1112", "technique": "Modify Registry"},
    "wscript.exe": {"mitre_id": "T1059.005", "technique": "Visual Basic / WSH"},
    "cscript.exe": {"mitre_id": "T1059.005", "technique": "Visual Basic / CScript"},
    "bitsadmin.exe": {"mitre_id": "T1197", "technique": "BITS Jobs Transfer"},
    "curl.exe": {"mitre_id": "T1105", "technique": "Ingress Tool Transfer"},
}

ENC_FLAG_RE = re.compile(
    r"(?:^|\s)-(?:enc|encodedcommand|e)\s+['\"]?([A-Za-z0-9+/=]{16,})['\"]?",
    re.IGNORECASE,
)
FROM_B64_RE = re.compile(
    r"FromBase64String\(\s*['\"]([A-Za-z0-9+/=]{16,})['\"]\s*\)",
    re.IGNORECASE,
)
URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _try_decode_base64(token: str) -> tuple[str | None, str | None]:
    padded = token + ("=" * ((4 - len(token) % 4) % 4))
    try:
        raw = base64.b64decode(padded, validate=False)
    except Exception:
        return None, None
    if not raw:
        return None, None

    # PowerShell -EncodedCommand uses UTF-16LE (interleaved 0x00 bytes for ASCII)
    if len(raw) >= 4 and len(raw) % 2 == 0 and raw[1::2].count(0) >= len(raw) // 3:
        try:
            txt16 = raw.decode("utf-16le")
            if sum(c.isprintable() or c in "\r\n\t" for c in txt16) / max(1, len(txt16)) >= 0.85:
                return txt16.strip(), "base64_utf16le"
        except UnicodeDecodeError:
            pass

    try:
        txt8 = raw.decode("utf-8")
        if sum(c.isprintable() or c in "\r\n\t" for c in txt8) / max(1, len(txt8)) >= 0.85:
            return txt8.strip(), "base64_utf8"
    except UnicodeDecodeError:
        pass

    return None, None


def analyze_command_line(image_name: str, command_line: str) -> dict[str, Any]:
    exe = image_name.rsplit("\\", 1)[-1].rsplit("/", 1)[-1].lower()
    lolbin = LOLBIN_CATALOG.get(exe)

    techniques_applied: list[str] = []
    normalized = command_line

    # 1. Strip CMD caret evasion (e.g., p^o^w^e^r^s^h^e^l^l)
    if normalized.count("^") >= 2:
        stripped = normalized.replace("^", "")
        if stripped != normalized:
            normalized = stripped
            techniques_applied.append("stripped_cmd_caret_evasion")

    # 2. Strip PowerShell backtick evasion (e.g., I`E`X, D`o`w`n`l`o`a`dString)
    if normalized.count("`") >= 2:
        stripped = normalized.replace("`", "")
        if stripped != normalized:
            normalized = stripped
            techniques_applied.append("stripped_powershell_backticks")

    decoded_payloads: list[str] = []

    for match in ENC_FLAG_RE.finditer(normalized):
        decoded, enc_scheme = _try_decode_base64(match.group(1))
        if decoded:
            if "`" in decoded:
                decoded = decoded.replace("`", "")
                if "stripped_powershell_backticks" not in techniques_applied:
                    techniques_applied.append("stripped_powershell_backticks")
            decoded_payloads.append(decoded)
            techniques_applied.append(f"decoded_{enc_scheme}")

    for match in FROM_B64_RE.finditer(normalized):
        decoded, enc_scheme = _try_decode_base64(match.group(1))
        if decoded and decoded not in decoded_payloads:
            decoded_payloads.append(decoded)
            techniques_applied.append(f"decoded_inline_{enc_scheme}")

    combined_text = "\n".join([normalized, *decoded_payloads])
    extracted_urls = sorted(set(URL_RE.findall(combined_text)))
    extracted_ips = sorted(set(IPV4_RE.findall(combined_text)))

    suspicious_markers: list[str] = []
    lower_combined = combined_text.lower()
    for marker, label in (
        ("-w hidden", "hidden_window"),
        ("-windowstyle hidden", "hidden_window"),
        ("-nop", "no_profile"),
        ("bypass", "execution_policy_bypass"),
        ("downloadstring", "remote_download_cradle"),
        ("invoke-webrequest", "web_download"),
        ("iex", "invoke_expression_eval"),
        ("invoke-expression", "invoke_expression_eval"),
        ("frombase64string", "inline_base64_decode"),
        ("currentversion\\run", "registry_run_persistence"),
        ("schtasks", "scheduled_task_creation"),
        ("lsass", "lsass_credential_target"),
        ("comsvcs.dll", "minidump_credential_dump"),
    ):
        if marker in lower_combined and label not in suspicious_markers:
            suspicious_markers.append(label)

    was_obfuscated = len(techniques_applied) > 0
    decoded_script = "\n".join(decoded_payloads) if decoded_payloads else (
        normalized if was_obfuscated else None
    )

    return {
        "executable": exe,
        "is_lolbin": lolbin is not None,
        "lolbin_mitre_id": lolbin["mitre_id"] if lolbin else None,
        "lolbin_technique": lolbin["technique"] if lolbin else None,
        "was_obfuscated": was_obfuscated,
        "deobfuscation_steps": techniques_applied,
        "raw_command": command_line,
        "decoded_command": decoded_script,
        "suspicious_markers": suspicious_markers,
        "extracted_urls": extracted_urls,
        "extracted_ips": extracted_ips,
    }
