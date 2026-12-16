from __future__ import annotations

import math
from collections import Counter, defaultdict
from datetime import datetime
from typing import Any


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return round(
        -sum((cnt / length) * math.log2(cnt / length) for cnt in counts.values()),
        3,
    )


def _parse_ts(iso_str: str) -> float | None:
    if not iso_str:
        return None
    try:
        return datetime.fromisoformat(iso_str.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def analyze_c2_and_dns(
    network_events: list[dict[str, Any]],
    dns_events: list[dict[str, Any]],
) -> dict[str, Any]:
    grouped_net: dict[tuple[str, int, str], list[dict[str, Any]]] = defaultdict(list)
    for ev in network_events:
        key = (str(ev.get("dest_ip", "")), int(ev.get("dest_port", 0)), str(ev.get("image", "")))
        grouped_net[key].append(ev)

    beacons: list[dict[str, Any]] = []
    for (dest_ip, dest_port, image), group in grouped_net.items():
        timestamps = sorted(t for t in (_parse_ts(g["timestamp"]) for g in group) if t is not None)
        total_bytes = sum(int(g.get("bytes_out", 0)) for g in group)
        deltas = [
            round(timestamps[i] - timestamps[i - 1], 2)
            for i in range(1, len(timestamps))
            if timestamps[i] >= timestamps[i - 1]
        ]

        mean_delta = 0.0
        cv = 1.0
        if deltas:
            mean_delta = sum(deltas) / len(deltas)
            if mean_delta > 0 and len(deltas) >= 2:
                variance = sum((d - mean_delta) ** 2 for d in deltas) / len(deltas)
                std_dev = math.sqrt(variance)
                cv = round(std_dev / mean_delta, 4)
            elif len(deltas) == 1:
                cv = 0.0

        is_periodic_beacon = len(group) >= 4 and len(deltas) >= 3 and cv <= 0.22 and mean_delta > 0
        beacons.append(
            {
                "dest_ip": dest_ip,
                "dest_port": dest_port,
                "process_image": image,
                "callback_count": len(group),
                "total_bytes_out": total_bytes,
                "mean_interval_seconds": round(mean_delta, 2),
                "jitter_cv": cv,
                "is_periodic_beacon": is_periodic_beacon,
            }
        )

    beacons.sort(key=lambda b: (not b["is_periodic_beacon"], -b["callback_count"]))

    dns_findings: list[dict[str, Any]] = []
    domain_groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for d in dns_events:
        q = str(d.get("query_name", "")).lower().rstrip(".")
        parts = [p for p in q.split(".") if p]
        base_domain = ".".join(parts[-2:]) if len(parts) >= 2 else q
        sub_label = ".".join(parts[:-2]) if len(parts) > 2 else ""
        entropy = shannon_entropy(sub_label.replace(".", ""))
        d_enriched = {
            **d,
            "base_domain": base_domain,
            "subdomain_payload": sub_label,
            "shannon_entropy": entropy,
            "is_high_entropy": len(sub_label) >= 16 and entropy >= 4.05,
        }
        domain_groups[base_domain].append(d_enriched)

    for base_dom, items in domain_groups.items():
        max_ent = max((x["shannon_entropy"] for x in items), default=0.0)
        avg_ent = round(sum(x["shannon_entropy"] for x in items) / max(1, len(items)), 3)
        high_cnt = sum(1 for x in items if x["is_high_entropy"])
        dns_findings.append(
            {
                "base_domain": base_dom,
                "query_count": len(items),
                "high_entropy_queries": high_cnt,
                "max_entropy": max_ent,
                "avg_entropy": avg_ent,
                "is_tunnel_or_dga": high_cnt >= 2 or (high_cnt == 1 and max_ent >= 4.25),
                "sample_queries": [x["query_name"] for x in items[:4]],
                "resolved_ips": sorted({x["query_results"] for x in items if x.get("query_results")}),
            }
        )

    dns_findings.sort(key=lambda x: (not x["is_tunnel_or_dga"], -x["max_entropy"]))

    return {
        "beacons": beacons,
        "dns_analysis": dns_findings,
    }
