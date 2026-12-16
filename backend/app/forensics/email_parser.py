from __future__ import annotations

import email
import email.policy
import hashlib
import re
from email.utils import parseaddr
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urlparse

from app.intel.ip_whois import lookup_ip_ownership

PROTECTED_BRAND_DOMAINS = (
    "acme.io",
    "acme-corp.com",
    "okta.com",
    "microsoftonline.com",
    "office365.com",
)

HIGH_RISK_EXTENSIONS = {
    ".docm",
    ".xlsm",
    ".pptm",
    ".lnk",
    ".iso",
    ".img",
    ".hta",
    ".js",
    ".vbs",
    ".wsf",
    ".ps1",
    ".exe",
    ".scr",
    ".bat",
    ".cmd",
    ".msi",
}

ARCHIVE_EXTENSIONS = {".zip", ".7z", ".rar", ".tar", ".gz"}

AUTH_KV_RE = re.compile(r"\b(spf|dkim|dmarc)=([a-zA-Z0-9_-]+)", re.IGNORECASE)
IPV4_IN_HEADER_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
RECEIVED_FROM_BY_RE = re.compile(
    r"from\s+([^\s;()]+).*?\bby\s+([^\s;()]+)(?:.*?;\s*(.+))?",
    re.IGNORECASE | re.DOTALL,
)
URL_LIKE_TEXT_RE = re.compile(
    r"^(?:https?://)?([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+)(?:/.*)?$"
)


class _AnchorExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[dict[str, str]] = []
        self._current_href: str | None = None
        self._text_parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() == "a":
            href = dict(attrs).get("href")
            if href:
                self._current_href = href.strip()
                self._text_parts = []

    def handle_data(self, data: str) -> None:
        if self._current_href is not None:
            self._text_parts.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "a" and self._current_href is not None:
            self.links.append(
                {
                    "href": self._current_href,
                    "display_text": "".join(self._text_parts).strip(),
                }
            )
            self._current_href = None
            self._text_parts = []


def _extract_domain(addr: str) -> str:
    if "@" not in addr:
        return ""
    return addr.rsplit("@", 1)[1].strip().lower().strip(">")


def _registrable_base(host: str) -> str:
    cleaned = host.lower().strip().rstrip(".")
    parts = [p for p in cleaned.split(".") if p]
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return cleaned


def _homoglyph_skeleton(domain: str) -> str:
    s = domain.lower()
    for src, dst in (("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("!", "i")):
        s = s.replace(src, dst)
    return s


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def check_lookalike_domain(domain: str) -> dict[str, Any]:
    d = domain.lower().strip()
    if not d:
        return {"is_lookalike": False, "impersonated_brand": None, "technique": None}

    is_punycode = "xn--" in d
    base = _registrable_base(d)

    for brand in PROTECTED_BRAND_DOMAINS:
        if base == brand or d.endswith(f".{brand}"):
            return {"is_lookalike": False, "impersonated_brand": None, "technique": None}

        if _homoglyph_skeleton(base) == _homoglyph_skeleton(brand):
            return {
                "is_lookalike": True,
                "impersonated_brand": brand,
                "technique": "homoglyph_substitution",
            }

        brand_stem = brand.split(".")[0]
        base_stem = base.split(".")[0]
        dist = _levenshtein(base_stem, brand_stem)
        if 1 <= dist <= 2:
            return {
                "is_lookalike": True,
                "impersonated_brand": brand,
                "technique": "punycode_idn" if is_punycode else f"typosquat_edit_distance_{dist}",
            }
        if brand_stem in base_stem and base != brand:
            return {
                "is_lookalike": True,
                "impersonated_brand": brand,
                "technique": "combo_squatting_brand_keyword",
            }

    if is_punycode:
        return {
            "is_lookalike": True,
            "impersonated_brand": "punycode_idn",
            "technique": "punycode_idn",
        }

    return {"is_lookalike": False, "impersonated_brand": None, "technique": None}


def parse_eml_artifact(raw_eml: str) -> dict[str, Any]:
    if not raw_eml or not raw_eml.strip():
        return {
            "present": False,
            "raw_sha256": "",
            "subject": "",
            "message_id": "",
            "date": "",
            "from_display": "",
            "from_addr": "",
            "from_domain": "",
            "reply_to_addr": "",
            "reply_to_domain": "",
            "return_path_addr": "",
            "return_path_domain": "",
            "to_addr": "",
            "authentication": {"spf": "none", "dkim": "none", "dmarc": "none"},
            "lookalike": {"is_lookalike": False, "impersonated_brand": None, "technique": None},
            "received_hops": [],
            "body_text": "",
            "links": [],
            "attachments": [],
            "phishing_signals": [],
        }

    raw_bytes = raw_eml.encode()
    raw_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    msg = email.message_from_string(raw_eml, policy=email.policy.default)

    from_display, from_addr = parseaddr(str(msg.get("From", "")))
    _, reply_to_addr = parseaddr(str(msg.get("Reply-To", "")))
    _, return_path_addr = parseaddr(str(msg.get("Return-Path", "")))
    _, to_addr = parseaddr(str(msg.get("To", "")))

    from_addr = from_addr.lower()
    reply_to_addr = reply_to_addr.lower()
    return_path_addr = return_path_addr.lower()
    to_addr = to_addr.lower()

    from_domain = _extract_domain(from_addr)
    reply_to_domain = _extract_domain(reply_to_addr)
    return_path_domain = _extract_domain(return_path_addr)

    auth = {"spf": "none", "dkim": "none", "dmarc": "none"}
    for hdr in msg.get_all("Authentication-Results", []):
        for key, val in AUTH_KV_RE.findall(str(hdr)):
            auth[key.lower()] = val.lower()

    received_raw = list(msg.get_all("Received", []))
    received_hops: list[dict[str, Any]] = []
    # Received headers are prepended top-down; reverse for origin -> destination hop waterfall
    for idx, rec in enumerate(reversed(received_raw), start=1):
        rec_clean = " ".join(str(rec).split())
        m = RECEIVED_FROM_BY_RE.search(rec_clean)
        ip_m = IPV4_IN_HEADER_RE.search(rec_clean)
        ip_val = ip_m.group(0) if ip_m else None
        ip_owner = None
        if ip_val:
            try:
                ip_owner = lookup_ip_ownership(ip_val)
            except ValueError:
                ip_owner = None
        received_hops.append(
            {
                "hop": idx,
                "from_host": m.group(1) if m else "unknown",
                "by_host": m.group(2) if m else "unknown",
                "ip": ip_val,
                "ip_profile": ip_owner,
                "timestamp": (m.group(3).strip() if m and m.group(3) else ""),
                "raw": rec_clean,
            }
        )

    plain_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[dict[str, Any]] = []

    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            disp = part.get_content_disposition()
            filename = part.get_filename()
            ctype = part.get_content_type()
            if disp == "attachment" or filename:
                payload_bytes = part.get_payload(decode=True) or b""
                attachments.append(_inspect_attachment(filename or "unnamed.bin", ctype, payload_bytes))
            elif ctype == "text/plain":
                plain_parts.append(str(part.get_content()))
            elif ctype == "text/html":
                html_parts.append(str(part.get_content()))
    else:
        ctype = msg.get_content_type()
        content = str(msg.get_content())
        if ctype == "text/html":
            html_parts.append(content)
        else:
            plain_parts.append(content)

    extractor = _AnchorExtractor()
    for h in html_parts:
        extractor.feed(h)

    links: list[dict[str, Any]] = []
    for item in extractor.links:
        href = item["href"]
        disp_txt = item["display_text"]
        parsed_href = urlparse(href)
        href_host = (parsed_href.hostname or "").lower()
        href_lookalike = check_lookalike_domain(href_host)

        m_disp = URL_LIKE_TEXT_RE.match(disp_txt.strip())
        displayed_host = m_disp.group(1).lower() if m_disp else None
        deceptive_mismatch = bool(
            displayed_host
            and href_host
            and _registrable_base(displayed_host) != _registrable_base(href_host)
        )
        links.append(
            {
                "href": href,
                "href_host": href_host,
                "display_text": disp_txt,
                "displayed_host": displayed_host,
                "deceptive_mismatch": deceptive_mismatch,
                "lookalike": href_lookalike,
            }
        )

    lookalike = check_lookalike_domain(from_domain)
    signals: list[dict[str, str]] = []

    if auth["dmarc"] == "fail":
        signals.append(
            {
                "code": "DMARC_FAIL",
                "severity": "high",
                "detail": f"Sender {from_domain} failed DMARC alignment (SPF={auth['spf']}, DKIM={auth['dkim']}).",
            }
        )
    elif auth["spf"] in {"fail", "softfail"}:
        signals.append(
            {
                "code": "SPF_ALIGNMENT_ANOMALY",
                "severity": "medium" if auth["dmarc"] == "pass" else "high",
                "detail": f"SPF returned {auth['spf']} for envelope sender {return_path_domain or from_domain}.",
            }
        )

    if lookalike["is_lookalike"]:
        signals.append(
            {
                "code": "LOOKALIKE_SENDER_DOMAIN",
                "severity": "critical",
                "detail": f"Sender domain '{from_domain}' impersonates '{lookalike['impersonated_brand']}' ({lookalike['technique']}).",
            }
        )

    if reply_to_domain and from_domain and _registrable_base(reply_to_domain) != _registrable_base(from_domain):
        signals.append(
            {
                "code": "REPLY_TO_DOMAIN_MISMATCH",
                "severity": "high",
                "detail": f"Reply-To domain '{reply_to_domain}' diverges from From domain '{from_domain}'.",
            }
        )

    for lnk in links:
        if lnk["deceptive_mismatch"]:
            signals.append(
                {
                    "code": "DECEPTIVE_HTML_ANCHOR",
                    "severity": "critical",
                    "detail": f"Anchor displays '{lnk['display_text']}' but routes to '{lnk['href_host']}'.",
                }
            )
        elif lnk["lookalike"]["is_lookalike"]:
            signals.append(
                {
                    "code": "LOOKALIKE_PHISHING_URL",
                    "severity": "high",
                    "detail": f"Embedded link host '{lnk['href_host']}' impersonates '{lnk['lookalike']['impersonated_brand']}'.",
                }
            )

    for att in attachments:
        if att["risk_level"] == "high_risk_executable_or_macro":
            signals.append(
                {
                    "code": "HIGH_RISK_ATTACHMENT",
                    "severity": "critical" if att["double_extension"] else "high",
                    "detail": f"Attachment '{att['filename']}' carries high-risk extension ({att['extension']}).",
                }
            )

    body_text = "\n".join(plain_parts).strip()
    if not body_text and html_parts:
        body_text = re.sub(r"<[^>]+>", " ", " ".join(html_parts))
        body_text = " ".join(body_text.split())

    return {
        "present": True,
        "raw_sha256": raw_sha256,
        "subject": str(msg.get("Subject", "")),
        "message_id": str(msg.get("Message-ID", "")),
        "date": str(msg.get("Date", "")),
        "from_display": from_display,
        "from_addr": from_addr,
        "from_domain": from_domain,
        "reply_to_addr": reply_to_addr,
        "reply_to_domain": reply_to_domain,
        "return_path_addr": return_path_addr,
        "return_path_domain": return_path_domain,
        "to_addr": to_addr,
        "authentication": auth,
        "lookalike": lookalike,
        "received_hops": received_hops,
        "body_text": body_text,
        "links": links,
        "attachments": attachments,
        "phishing_signals": signals,
    }


def _inspect_attachment(filename: str, content_type: str, payload: bytes) -> dict[str, Any]:
    lower = filename.lower()
    parts = [p for p in lower.split(".") if p]
    ext = f".{parts[-1]}" if len(parts) >= 2 else ""
    double_ext = False
    if len(parts) >= 3:
        prev_ext = f".{parts[-2]}"
        if prev_ext in {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png"} and ext in HIGH_RISK_EXTENSIONS:
            double_ext = True

    if ext in HIGH_RISK_EXTENSIONS or double_ext:
        risk = "high_risk_executable_or_macro"
    elif ext in ARCHIVE_EXTENSIONS:
        risk = "archive_container"
    else:
        risk = "standard"

    return {
        "filename": filename,
        "content_type": content_type,
        "size_bytes": len(payload),
        "sha256": hashlib.sha256(payload).hexdigest(),
        "extension": ext,
        "double_extension": double_ext,
        "risk_level": risk,
    }
