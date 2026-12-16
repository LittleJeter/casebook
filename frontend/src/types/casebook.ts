export interface IpOwnershipProfile {
  ip: string;
  defanged_ip: string;
  indexed: boolean;
  owner_org: string;
  isp: string;
  asn: string;
  cidr_block: string;
  rir: string;
  country: string;
  country_code: string;
  city: string;
  ptr_record: string;
  infra_type: string;
  abuse_contact: string;
  hosting_risk:
    | 'high_risk_hosting'
    | 'rented_cloud_vps'
    | 'shared_cloud'
    | 'trusted_provider'
    | 'internal_lan'
    | 'unknown';
  analyst_insight: string;
}

export interface EmailHop {
  hop: number;
  from_host: string;
  by_host: string;
  ip: string | null;
  ip_profile?: IpOwnershipProfile | null;
  timestamp: string;
  raw: string;
}

export interface EmailLink {
  href: string;
  href_host: string;
  display_text: string;
  displayed_host: string | null;
  deceptive_mismatch: boolean;
  lookalike: {
    is_lookalike: boolean;
    impersonated_brand: string | null;
    technique: string | null;
  };
}

export interface EmailAttachment {
  filename: string;
  content_type: string;
  size_bytes: number;
  sha256: string;
  extension: string;
  double_extension: boolean;
  risk_level: 'high_risk_executable_or_macro' | 'archive_container' | 'standard';
}

export interface EmailDissection {
  present: boolean;
  raw_sha256: string;
  subject: string;
  message_id: string;
  date: string;
  from_display: string;
  from_addr: string;
  from_domain: string;
  reply_to_addr: string;
  reply_to_domain: string;
  return_path_addr: string;
  return_path_domain: string;
  to_addr: string;
  authentication: {
    spf: string;
    dkim: string;
    dmarc: string;
  };
  lookalike: {
    is_lookalike: boolean;
    impersonated_brand: string | null;
    technique: string | null;
  };
  received_hops: EmailHop[];
  body_text: string;
  links: EmailLink[];
  attachments: EmailAttachment[];
  phishing_signals: Array<{
    code: string;
    severity: string;
    detail: string;
  }>;
}

export interface FlattenedProcess {
  process_guid: string;
  parent_process_guid: string | null;
  pid: number;
  ppid: number;
  timestamp: string;
  image: string;
  executable: string;
  user: string;
  integrity_level: string;
  sha256: string | null;
  depth: number;
  child_count: number;
  lineage_flags: string[];
  deobfuscation: {
    executable: string;
    is_lolbin: boolean;
    lolbin_mitre_id: string | null;
    lolbin_technique: string | null;
    was_obfuscated: boolean;
    deobfuscation_steps: string[];
    raw_command: string;
    decoded_command: string | null;
    suspicious_markers: string[];
    extracted_urls: string[];
    extracted_ips: string[];
  };
  network_connections: Array<{
    timestamp: string;
    dest_ip: string;
    dest_port: number;
    protocol: string;
    bytes_out: number;
  }>;
  dns_queries: Array<{
    timestamp: string;
    query_name: string;
    query_results: string;
  }>;
  files_created: Array<{
    timestamp: string;
    target_filename: string;
    sha256: string | null;
  }>;
  registry_writes: Array<{
    timestamp: string;
    target_object: string;
    details: string;
  }>;
  process_access: Array<{
    timestamp: string;
    target_image: string;
    granted_access: string;
  }>;
}

export interface BeaconFinding {
  dest_ip: string;
  dest_port: number;
  process_image: string;
  callback_count: number;
  total_bytes_out: number;
  mean_interval_seconds: number;
  jitter_cv: number;
  is_periodic_beacon: boolean;
  ip_profile?: IpOwnershipProfile | null;
}

export interface DnsEntropyFinding {
  base_domain: string;
  query_count: number;
  high_entropy_queries: number;
  max_entropy: number;
  avg_entropy: number;
  is_tunnel_or_dga: boolean;
  sample_queries: string[];
  resolved_ips: string[];
}

export interface EnrichedIoc {
  ioc_type: 'ipv4' | 'domain' | 'url' | 'email' | 'sha256';
  raw_value: string;
  defanged_value: string;
  verdict: 'malicious' | 'suspicious' | 'unattributed_unknown' | 'benign_known';
  confidence: number;
  threat_family: string;
  asn: string;
  first_seen_days: number | null;
  intel_source: string;
  local_context: string;
  ip_profile?: IpOwnershipProfile | null;
}

export interface DetectionHit {
  rule_id: string;
  rule_name: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  log_source: string;
  mitre_tactic: string;
  mitre_technique: string;
  mitre_technique_name: string;
  evidence: string;
  suppressed: boolean;
  suppressed_by: string | null;
  response_steps: string[];
}

export interface EvidenceBlock {
  id: number;
  seq: number;
  artifact_type: string;
  label: string;
  content_excerpt: string;
  sha256_digest: string;
  prev_chain_hash: string;
  chain_hash: string;
  pinned_by: string;
  pinned_at: string;
  note: string;
}

export interface TimelineMilestone {
  timestamp: string;
  stage: string;
  title: string;
  detail: string;
  kind: 'danger' | 'warning' | 'brand' | 'safe' | 'info';
}

export interface SlaMetrics {
  target_minutes: number;
  mttd_seconds: number | null;
  mttd_display: string;
  mttc_seconds: number | null;
  mttc_display: string;
  sla_status: string;
  sla_label: string;
}

export interface FleetBlastRadius {
  queried_indicator: string;
  defanged_indicator: string;
  indexed_in_fleet: boolean;
  campaign_note: string;
  mailbox_hit_count: number;
  unopened_mailboxes_to_purge: number;
  endpoint_hit_count: number;
  mailbox_hits: Array<{
    recipient: string;
    host_name: string;
    delivery_state: string;
    plain_status: string;
  }>;
  endpoint_hits: Array<{
    host_name: string;
    user: string;
    artifact: string;
    compromised: boolean;
  }>;
  related_cases: Array<{
    slug: string;
    case_number: string;
    title: string;
    host_name: string;
  }>;
}

export interface ScratchpadResult {
  input_sha256: string;
  transforms_applied: string[];
  decoded_text: string;
  suspicious_markers: string[];
  defanged_iocs: Array<{
    ioc_type: string;
    defanged_value: string;
    owner_summary: string | null;
  }>;
}

export interface CustodyVerification {
  valid: boolean;
  entry_count: number;
  head_hash: string;
  broken_at_seq: number | null;
  failure_reason: string | null;
  blocks?: EvidenceBlock[];
}

export interface CaseTabSummary {
  slug: string;
  case_number: string;
  title: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  status: 'open' | 'investigating' | 'contained' | 'closed';
  disposition: string;
  host_name: string;
  affected_user: string;
  is_active: boolean;
}

export interface ActiveDossier {
  case: {
    slug: string;
    case_number: string;
    title: string;
    summary: string;
    severity: 'critical' | 'high' | 'medium' | 'low';
    status: 'open' | 'investigating' | 'contained' | 'closed';
    disposition: string;
    analyst_notes: string;
    host_name: string;
    host_ip: string;
    affected_user: string;
    opened_at: string;
    first_triaged_at: string | null;
    closed_at: string | null;
  };
  kpis: {
    active_detections: number;
    suppressed_detections: number;
    malicious_iocs: number;
    total_iocs: number;
    process_count: number;
    obfuscated_scripts: number;
    periodic_beacons: number;
    high_entropy_dns: number;
    pinned_evidence: number;
    containment_actions: number;
  };
  email: EmailDissection;
  edr: {
    flattened_processes: FlattenedProcess[];
  };
  network: {
    beacons: BeaconFinding[];
    dns_analysis: DnsEntropyFinding[];
  };
  iocs: EnrichedIoc[];
  detections: DetectionHit[];
  evidence_locker: EvidenceBlock[];
  custody_status: CustodyVerification;
  response_actions: Array<{
    id: number;
    action_type: string;
    target: string;
    vendor_cli: string;
    executed_by: string;
    executed_at: string;
  }>;
  recommended_playbooks: Array<{
    priority?: number;
    phase?: string;
    urgency?: 'immediate' | 'high' | 'follow_up';
    action_type: string;
    label: string;
    why_recommended?: string;
    target: string;
    cli_preview: string;
  }>;
  analyst_guidance?: {
    headline_priority: string;
    avoid_mistake: string;
    manual_followups: string[];
  };
  timeline?: TimelineMilestone[];
  sla?: SlaMetrics;
  fleet_blast_radius?: FleetBlastRadius;
}

export interface TuningRuleItem {
  id: number;
  rule_id: string;
  scope_field: string;
  scope_value: string;
  justification: string;
  created_by: string;
  created_at: string;
  expires_at: string;
}

export interface WorkbenchPayload {
  cases: CaseTabSummary[];
  active_dossier: ActiveDossier;
  tuning_rules: TuningRuleItem[];
  invariants: Array<{ name: string; detail: string }>;
}

export interface SocRuleItem {
  id: string;
  name: string;
  description: string;
  severity: string;
  log_source: string;
  enabled: boolean;
  enabled_by_default: boolean;
  mitre_attack: {
    tactic: string;
    technique_id: string;
    technique_name: string;
  };
  rationale: string;
  false_positives: string[];
  response_steps: string[];
  raw_yaml: string;
  sigma_yaml: string;
  triggered_cases: number;
}

export interface CaseExportPackage {
  filename_base: string;
  generated_at: string;
  postmortem_markdown: string;
  stix_bundle: Record<string, unknown>;
}
