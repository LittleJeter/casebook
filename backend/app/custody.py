from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import EvidenceLockerItem
from app.security import safe_cli_token

GENESIS_CUSTODY_HASH = "0" * 64


def compute_artifact_sha256(content: str) -> str:
    return hashlib.sha256(content.strip().encode()).hexdigest()


def compute_custody_chain_hash(
    seq: int,
    prev_chain_hash: str,
    case_slug: str,
    artifact_type: str,
    sha256_digest: str,
    pinned_by: str,
    pinned_at: str,
    note: str,
) -> str:
    canonical = (
        f"{seq}|{prev_chain_hash}|{case_slug}|{artifact_type}|"
        f"{sha256_digest}|{pinned_by}|{pinned_at}|{note}"
    )
    return hashlib.sha256(canonical.encode()).hexdigest()


def pin_evidence_item(
    db: Session,
    *,
    case_slug: str,
    artifact_type: str,
    label: str,
    content_excerpt: str,
    pinned_by: str = "analyst.soc@acme.io",
    note: str = "",
    pinned_at: str | None = None,
) -> EvidenceLockerItem:
    existing = list(
        db.scalars(
            select(EvidenceLockerItem)
            .where(EvidenceLockerItem.case_slug == case_slug)
            .order_by(EvidenceLockerItem.seq.asc())
        )
    )
    seq = (existing[-1].seq + 1) if existing else 1
    prev_hash = existing[-1].chain_hash if existing else GENESIS_CUSTODY_HASH
    ts = pinned_at or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    sha256_digest = compute_artifact_sha256(content_excerpt)
    chain_hash = compute_custody_chain_hash(
        seq=seq,
        prev_chain_hash=prev_hash,
        case_slug=case_slug,
        artifact_type=artifact_type,
        sha256_digest=sha256_digest,
        pinned_by=pinned_by,
        pinned_at=ts,
        note=note,
    )
    row = EvidenceLockerItem(
        case_slug=case_slug,
        seq=seq,
        artifact_type=artifact_type,
        label=label,
        content_excerpt=content_excerpt,
        sha256_digest=sha256_digest,
        prev_chain_hash=prev_hash,
        chain_hash=chain_hash,
        pinned_by=pinned_by,
        pinned_at=ts,
        note=note,
    )
    db.add(row)
    db.flush()
    return row


def verify_case_custody_chain(db: Session, case_slug: str) -> dict[str, Any]:
    items = list(
        db.scalars(
            select(EvidenceLockerItem)
            .where(EvidenceLockerItem.case_slug == case_slug)
            .order_by(EvidenceLockerItem.seq.asc())
        )
    )
    expected_prev = GENESIS_CUSTODY_HASH
    blocks: list[dict[str, Any]] = []

    for idx, item in enumerate(items, start=1):
        expected_digest = compute_artifact_sha256(item.content_excerpt)
        expected_chain = compute_custody_chain_hash(
            seq=item.seq,
            prev_chain_hash=item.prev_chain_hash,
            case_slug=item.case_slug,
            artifact_type=item.artifact_type,
            sha256_digest=item.sha256_digest,
            pinned_by=item.pinned_by,
            pinned_at=item.pinned_at,
            note=item.note,
        )
        blocks.append(
            {
                "id": item.id,
                "seq": item.seq,
                "artifact_type": item.artifact_type,
                "label": item.label,
                "content_excerpt": item.content_excerpt,
                "sha256_digest": item.sha256_digest,
                "prev_chain_hash": item.prev_chain_hash,
                "chain_hash": item.chain_hash,
                "pinned_by": item.pinned_by,
                "pinned_at": item.pinned_at,
                "note": item.note,
            }
        )
        if item.seq != idx:
            return {
                "valid": False,
                "entry_count": len(items),
                "head_hash": items[-1].chain_hash,
                "broken_at_seq": item.seq,
                "failure_reason": f"Sequence gap detected at block #{item.seq} (expected #{idx}).",
                "blocks": blocks,
            }
        if item.prev_chain_hash != expected_prev:
            return {
                "valid": False,
                "entry_count": len(items),
                "head_hash": items[-1].chain_hash,
                "broken_at_seq": item.seq,
                "failure_reason": f"prev_chain_hash mismatch on block #{item.seq}.",
                "blocks": blocks,
            }
        if item.sha256_digest != expected_digest or item.chain_hash != expected_chain:
            return {
                "valid": False,
                "entry_count": len(items),
                "head_hash": items[-1].chain_hash,
                "broken_at_seq": item.seq,
                "failure_reason": f"Evidence content or metadata tampered at block #{item.seq}.",
                "blocks": blocks,
            }
        expected_prev = item.chain_hash

    return {
        "valid": True,
        "entry_count": len(items),
        "head_hash": items[-1].chain_hash if items else GENESIS_CUSTODY_HASH,
        "broken_at_seq": None,
        "failure_reason": None,
        "blocks": blocks,
    }


def synthesize_containment_cli(action_type: str, target: str) -> str:
    quoted = safe_cli_token(target)
    if action_type == "isolate_host":
        return (
            f"falconctl --contain-host --hostname {quoted} "
            f"--comment 'Casebook SOC network containment (EDR tunnel preserved)'"
        )
    if action_type == "block_sender_domain":
        return (
            f"New-TenantAllowBlockListItems -ListType Sender -Block "
            f"-Entries {quoted} -NoExpiration:$false -ExpirationDate (Get-Date).AddDays(30)"
        )
    if action_type == "ban_sha256_hash":
        return (
            f"defender-cli indicator add --type FileSha256 --value {quoted} "
            f"--action BlockAndRemediate --severity High"
        )
    if action_type == "sinkhole_c2_domain":
        return (
            f"unbound-control local_zone {quoted} always_nxdomain && "
            f"paloalto-edl-cli append --list soc-c2-blocklist --entry {quoted}"
        )
    if action_type == "revoke_oauth_sessions":
        return (
            f"okta-cli users clear-sessions --user {quoted} --oauth-tokens && "
            f"Revoke-MgUserSignInSession -UserId {quoted}"
        )
    raise ValueError(f"Unsupported containment action_type: {action_type}")
