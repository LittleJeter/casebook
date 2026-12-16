from __future__ import annotations

from typing import Any

from app.forensics.deobfuscator import analyze_command_line

OFFICE_AND_USER_LURE_PARENTS = {
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "acrord32.exe",
    "explorer.exe",
}


def build_edr_process_tree(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Assemble Sysmon/EDR events into an ordered parent-child process tree."""
    sorted_events = sorted(events, key=lambda e: str(e.get("timestamp", "")))

    nodes_by_guid: dict[str, dict[str, Any]] = {}
    all_network_events: list[dict[str, Any]] = []
    all_dns_events: list[dict[str, Any]] = []
    all_file_events: list[dict[str, Any]] = []
    all_registry_events: list[dict[str, Any]] = []
    all_process_access: list[dict[str, Any]] = []

    for ev in sorted_events:
        eid = int(ev.get("event_id", 1))
        guid = str(ev.get("process_guid") or f"proc-{ev.get('pid', '0')}")
        image = str(ev.get("image") or "unknown.exe")
        exe = image.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]

        if eid == 1:
            cmd = str(ev.get("command_line") or image)
            analysis = analyze_command_line(image, cmd)
            nodes_by_guid[guid] = {
                "process_guid": guid,
                "parent_process_guid": ev.get("parent_process_guid"),
                "pid": int(ev.get("pid", 0)),
                "ppid": int(ev.get("ppid", 0)),
                "timestamp": str(ev.get("timestamp", "")),
                "image": image,
                "executable": exe,
                "user": str(ev.get("user", "ACME\\user")),
                "integrity_level": str(ev.get("integrity_level", "Medium")),
                "sha256": ev.get("sha256"),
                "deobfuscation": analysis,
                "network_connections": [],
                "dns_queries": [],
                "files_created": [],
                "registry_writes": [],
                "process_access": [],
                "lineage_flags": [],
                "children": [],
            }
        elif eid == 3:
            net_item = {
                "timestamp": str(ev.get("timestamp", "")),
                "process_guid": guid,
                "image": exe,
                "dest_ip": str(ev.get("dest_ip", "")),
                "dest_port": int(ev.get("dest_port", 0)),
                "protocol": str(ev.get("protocol", "tcp")),
                "bytes_out": int(ev.get("bytes_out", 0)),
            }
            all_network_events.append(net_item)
            if guid in nodes_by_guid:
                nodes_by_guid[guid]["network_connections"].append(net_item)
        elif eid == 22:
            dns_item = {
                "timestamp": str(ev.get("timestamp", "")),
                "process_guid": guid,
                "image": exe,
                "query_name": str(ev.get("query_name", "")).lower().rstrip("."),
                "query_results": str(ev.get("query_results", "")),
            }
            all_dns_events.append(dns_item)
            if guid in nodes_by_guid:
                nodes_by_guid[guid]["dns_queries"].append(dns_item)
        elif eid == 11:
            f_item = {
                "timestamp": str(ev.get("timestamp", "")),
                "process_guid": guid,
                "image": exe,
                "target_filename": str(ev.get("target_filename", "")),
                "sha256": ev.get("sha256"),
            }
            all_file_events.append(f_item)
            if guid in nodes_by_guid:
                nodes_by_guid[guid]["files_created"].append(f_item)
        elif eid == 13:
            r_item = {
                "timestamp": str(ev.get("timestamp", "")),
                "process_guid": guid,
                "image": exe,
                "target_object": str(ev.get("target_object", "")),
                "details": str(ev.get("details", "")),
            }
            all_registry_events.append(r_item)
            if guid in nodes_by_guid:
                nodes_by_guid[guid]["registry_writes"].append(r_item)
        elif eid == 10:
            pa_item = {
                "timestamp": str(ev.get("timestamp", "")),
                "process_guid": guid,
                "image": exe,
                "target_image": str(ev.get("target_image", "")),
                "granted_access": str(ev.get("granted_access", "")),
            }
            all_process_access.append(pa_item)
            if guid in nodes_by_guid:
                nodes_by_guid[guid]["process_access"].append(pa_item)

    roots: list[dict[str, Any]] = []
    for guid, node in nodes_by_guid.items():
        parent_guid = node.get("parent_process_guid")
        if parent_guid and parent_guid in nodes_by_guid and parent_guid != guid:
            parent = nodes_by_guid[parent_guid]
            parent["children"].append(node)
            parent_exe = parent["executable"].lower()
            if parent_exe in OFFICE_AND_USER_LURE_PARENTS and node["deobfuscation"]["is_lolbin"]:
                node["lineage_flags"].append("OFFICE_OR_EXPLORER_SPAWNED_LOLBIN")
        else:
            roots.append(node)

    for node in nodes_by_guid.values():
        if node["deobfuscation"]["was_obfuscated"]:
            node["lineage_flags"].append("OBFUSCATED_SCRIPT_PAYLOAD")
        if node["deobfuscation"]["is_lolbin"] and node["network_connections"]:
            node["lineage_flags"].append("LOLBIN_EXTERNAL_EGRESS")
        if any("lsass.exe" in pa["target_image"].lower() for pa in node["process_access"]):
            node["lineage_flags"].append("LSASS_MEMORY_ACCESS")
        if any("currentversion\\run" in rw["target_object"].lower() for rw in node["registry_writes"]):
            node["lineage_flags"].append("REGISTRY_RUN_PERSISTENCE")
        if node["executable"].lower() == "schtasks.exe" and "/create" in node["deobfuscation"]["raw_command"].lower():
            node["lineage_flags"].append("SCHEDULED_TASK_PERSISTENCE")

    flattened: list[dict[str, Any]] = []

    def _walk(n: dict[str, Any], depth: int) -> None:
        flat_copy = {k: v for k, v in n.items() if k != "children"}
        flat_copy["depth"] = depth
        flat_copy["child_count"] = len(n["children"])
        flattened.append(flat_copy)
        for ch in n["children"]:
            _walk(ch, depth + 1)

    for r in roots:
        _walk(r, 0)

    return {
        "roots": roots,
        "flattened_processes": flattened,
        "network_events": all_network_events,
        "dns_events": all_dns_events,
        "file_events": all_file_events,
        "registry_events": all_registry_events,
        "process_access_events": all_process_access,
    }
