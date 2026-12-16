from __future__ import annotations

import ipaddress
from typing import Any

# Deterministic offline IP WHOIS / RDAP / ASN & CIDR prefix intelligence registry.
# Matches exact IPs first, then longest-prefix CIDR network blocks.
# Unknown public IPs strictly return 'Unindexed Public Allocation' (never fabricated!).
EXACT_IP_OWNERSHIP: dict[str, dict[str, Any]] = {
    "198.51.100.42": {
        "owner_org": "Bulletproof-VPS Hosting B.V.",
        "isp": "Serverius / Offshore VPS Transit",
        "asn": "AS209854",
        "cidr_block": "198.51.100.0/24",
        "rir": "RIPE NCC",
        "country": "Netherlands",
        "country_code": "NL",
        "city": "Amsterdam",
        "ptr_record": "mail-out-42.bulletproof-vps.nl",
        "infra_type": "Bulletproof / High-Abuse VPS",
        "abuse_contact": "abuse-null@bulletproof-vps.nl",
        "hosting_risk": "high_risk_hosting",
        "analyst_insight": (
            "Registered to an offshore VPS host with minimal abuse enforcement rather than "
            "corporate mail or Microsoft/Google infrastructure — frequently rented for C2 redirectors and spearphishing relays."
        ),
    },
    "203.0.113.88": {
        "owner_org": "DigitalOcean, LLC",
        "isp": "DigitalOcean Cloud Droplet (FRA1)",
        "asn": "AS14061",
        "cidr_block": "203.0.113.0/24",
        "rir": "ARIN / RIPE",
        "country": "Germany",
        "country_code": "DE",
        "city": "Frankfurt",
        "ptr_record": "proxy-fra1.okta-auth-proxy.net",
        "infra_type": "Self-Service Cloud VPS",
        "abuse_contact": "abuse@digitalocean.com",
        "hosting_risk": "rented_cloud_vps",
        "analyst_insight": (
            "Owned by DigitalOcean (AS14061), NOT Okta Workforce Identity (AS394699). "
            "Confirms the 'Okta' login link runs on a rented attacker VPS reverse proxy (Evilginx AitM)."
        ),
    },
    "198.51.100.211": {
        "owner_org": "Contabo GmbH",
        "isp": "Contabo Dedicated & VPS Hosting",
        "asn": "AS51167",
        "cidr_block": "198.51.100.192/26",
        "rir": "RIPE NCC",
        "country": "Germany",
        "country_code": "DE",
        "city": "Nuremberg",
        "ptr_record": "relay9.fileshare-cdn.org",
        "infra_type": "Low-Cost Unmanaged VPS",
        "abuse_contact": "abuse@contabo.de",
        "hosting_risk": "rented_cloud_vps",
        "analyst_insight": (
            "Unmanaged budget VPS acting simultaneously as the custom authoritative DNS nameserver "
            "for exfil-dns-gate.org and HTA payload server — classic single-box DNS tunneling setup."
        ),
    },
    "167.89.101.45": {
        "owner_org": "Twilio SendGrid, Inc.",
        "isp": "SendGrid Outbound Transactional Mail",
        "asn": "AS11377",
        "cidr_block": "167.89.0.0/17",
        "rir": "ARIN",
        "country": "United States",
        "country_code": "US",
        "city": "Denver, CO",
        "ptr_record": "o1.ptr4192.sendgrid.net",
        "infra_type": "Verified Enterprise Email Provider (ESP)",
        "abuse_contact": "abuse@sendgrid.com",
        "hosting_risk": "trusted_provider",
        "analyst_insight": (
            "Owned by Twilio SendGrid's dedicated outbound mail block. Legitimate SaaS vendors "
            "commonly send invoices from SendGrid IPs — verify DKIM/DMARC alignment on the From domain."
        ),
    },
}

CIDR_PREFIX_OWNERSHIP: list[tuple[ipaddress.IPv4Network, dict[str, Any]]] = [
    (
        ipaddress.ip_network("167.89.0.0/17"),
        {
            "owner_org": "Twilio SendGrid, Inc.",
            "isp": "SendGrid Transactional Email Network",
            "asn": "AS11377",
            "rir": "ARIN",
            "country": "United States",
            "country_code": "US",
            "city": "Denver, CO",
            "ptr_record": "ptr.sendgrid.net",
            "infra_type": "Verified Enterprise Email Provider (ESP)",
            "abuse_contact": "abuse@sendgrid.com",
            "hosting_risk": "trusted_provider",
            "analyst_insight": "Official Twilio SendGrid mail egress range.",
        },
    ),
    (
        ipaddress.ip_network("1.1.1.0/24"),
        {
            "owner_org": "Cloudflare, Inc.",
            "isp": "APNIC / Cloudflare Public Resolver & Anycast",
            "asn": "AS13335",
            "rir": "APNIC",
            "country": "Anycast (Global)",
            "country_code": "US",
            "city": "San Francisco, CA",
            "ptr_record": "one.one.one.one",
            "infra_type": "Public DNS & CDN Anycast",
            "abuse_contact": "abuse@cloudflare.com",
            "hosting_risk": "trusted_provider",
            "analyst_insight": "Cloudflare 1.1.1.1 public DNS resolver.",
        },
    ),
    (
        ipaddress.ip_network("8.8.8.0/24"),
        {
            "owner_org": "Google LLC",
            "isp": "Google Public DNS Anycast",
            "asn": "AS15169",
            "rir": "ARIN",
            "country": "United States",
            "country_code": "US",
            "city": "Mountain View, CA",
            "ptr_record": "dns.google",
            "infra_type": "Public DNS & Cloud Infrastructure",
            "abuse_contact": "network-abuse@google.com",
            "hosting_risk": "trusted_provider",
            "analyst_insight": "Google 8.8.8.8 public DNS resolver.",
        },
    ),
    (
        ipaddress.ip_network("159.65.0.0/16"),
        {
            "owner_org": "DigitalOcean, LLC",
            "isp": "DigitalOcean Cloud Compute",
            "asn": "AS14061",
            "rir": "ARIN",
            "country": "United States",
            "country_code": "US",
            "city": "New York, NY",
            "ptr_record": "droplet.digitalocean.com",
            "infra_type": "Self-Service Cloud VPS",
            "abuse_contact": "abuse@digitalocean.com",
            "hosting_risk": "rented_cloud_vps",
            "analyst_insight": "General DigitalOcean customer VM range — verify whether an internal team owns this droplet.",
        },
    ),
    (
        ipaddress.ip_network("52.0.0.0/11"),
        {
            "owner_org": "Amazon Technologies Inc. (AWS)",
            "isp": "Amazon Web Services EC2 / CloudFront",
            "asn": "AS16509",
            "rir": "ARIN",
            "country": "United States",
            "country_code": "US",
            "city": "Ashburn, VA",
            "ptr_record": "compute-1.amazonaws.com",
            "infra_type": "Hyperscale Cloud Compute",
            "abuse_contact": "trustandsafety@support.aws.com",
            "hosting_risk": "shared_cloud",
            "analyst_insight": "AWS EC2 public range — hosts both legitimate SaaS backends and short-lived attacker redirectors.",
        },
    ),
    (
        ipaddress.ip_network("20.0.0.0/11"),
        {
            "owner_org": "Microsoft Corporation (Azure)",
            "isp": "Microsoft Azure Cloud Compute",
            "asn": "AS8075",
            "rir": "ARIN",
            "country": "United States",
            "country_code": "US",
            "city": "Redmond, WA",
            "ptr_record": "cloudapp.azure.com",
            "infra_type": "Hyperscale Cloud Compute",
            "abuse_contact": "cert@microsoft.com",
            "hosting_risk": "shared_cloud",
            "analyst_insight": "Microsoft Azure public tenant compute block.",
        },
    ),
]


def lookup_ip_ownership(ip_str: str) -> dict[str, Any]:
    cleaned = ip_str.strip().replace("[.]", ".")
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise ValueError(f"'{ip_str}' is not a valid IP address") from exc

    defanged = cleaned.replace(".", "[.]")

    if cleaned in EXACT_IP_OWNERSHIP:
        rec = EXACT_IP_OWNERSHIP[cleaned]
        return {
            "ip": cleaned,
            "defanged_ip": defanged,
            "indexed": True,
            **rec,
        }

    if isinstance(addr, ipaddress.IPv4Address):
        # Check RFC 1918 internal corporate ranges (excluding RFC 5737 test-nets used as public fixtures)
        if not cleaned.startswith(("198.51.100.", "203.0.113.", "192.0.2.")) and (
            addr.is_private or addr.is_loopback
        ):
            return {
                "ip": cleaned,
                "defanged_ip": defanged,
                "indexed": True,
                "owner_org": "ACME Corp Internal Network (RFC 1918)",
                "isp": "Internal Corporate LAN / VPN",
                "asn": "Private-ASN",
                "cidr_block": "10.0.0.0/8" if cleaned.startswith("10.") else "RFC1918-Private",
                "rir": "IANA Private",
                "country": "Internal",
                "country_code": "LAN",
                "city": "Corporate Campus",
                "ptr_record": "internal.acme.io",
                "infra_type": "Internal Enterprise Endpoint / Relay",
                "abuse_contact": "soc@acme.io",
                "hosting_risk": "internal_lan",
                "analyst_insight": "Private internal corporate IP address inside ACME's network perimeter.",
            }

        best_match: tuple[int, ipaddress.IPv4Network, dict[str, Any]] | None = None
        for net, meta in CIDR_PREFIX_OWNERSHIP:
            if addr in net and (best_match is None or net.prefixlen > best_match[0]):
                best_match = (net.prefixlen, net, meta)

        if best_match is not None:
            _, net, meta = best_match
            return {
                "ip": cleaned,
                "defanged_ip": defanged,
                "indexed": True,
                "cidr_block": str(net),
                **meta,
            }

    # Invariant #3: Never fabricate WHOIS ownership for unindexed public IPs!
    return {
        "ip": cleaned,
        "defanged_ip": defanged,
        "indexed": False,
        "owner_org": "Unindexed Public Allocation",
        "isp": "Not in Offline WHOIS / RDAP Snapshot",
        "asn": "Unindexed",
        "cidr_block": "Unknown",
        "rir": "Unindexed",
        "country": "Unknown",
        "country_code": "--",
        "city": "Unknown",
        "ptr_record": "Not resolved offline",
        "infra_type": "Unattributed Public Host",
        "abuse_contact": "Unknown",
        "hosting_risk": "unknown",
        "analyst_insight": (
            "No offline WHOIS/ASN record matched this IP. Query live ARIN/RIPE RDAP before attributing ownership."
        ),
    }
