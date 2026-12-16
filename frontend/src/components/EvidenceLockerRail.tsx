import { useEffect, useState } from 'react';
import {
  AlertOctagon,
  BookmarkPlus,
  Building2,
  CheckCircle2,
  ClipboardCheck,
  Clock,
  Copy,
  FileText,
  Globe,
  Lock,
  MapPin,
  Radio,
  Search,
  ShieldCheck,
  Users,
  Zap,
} from 'lucide-react';
import { api } from '../api/client';
import type {
  ActiveDossier,
  FleetBlastRadius,
  IpOwnershipProfile,
} from '../types/casebook';

interface NetworkIocStepProps {
  dossier: ActiveDossier;
  onPin: (payload: {
    artifact_type: string;
    label: string;
    content_excerpt: string;
    note?: string;
  }) => Promise<void>;
  onNotify: (msg: string) => void;
}

function friendlyVerdict(v: string) {
  if (v === 'malicious') return { label: 'Confirmed Malicious', cls: 'pill-danger' };
  if (v === 'suspicious') return { label: 'Suspicious', cls: 'pill-warn' };
  if (v === 'benign_known') return { label: 'Verified Safe Vendor', cls: 'pill-safe' };
  return { label: 'Unlisted (Unknown)', cls: '' };
}

function riskPillForHosting(risk: IpOwnershipProfile['hosting_risk']) {
  if (risk === 'high_risk_hosting') return 'pill-danger';
  if (risk === 'rented_cloud_vps') return 'pill-warn';
  if (risk === 'trusted_provider') return 'pill-safe';
  if (risk === 'shared_cloud' || risk === 'internal_lan') return 'pill-brand';
  return '';
}

export function NetworkAndIocStep({ dossier, onPin, onNotify }: NetworkIocStepProps) {
  const { network, iocs } = dossier;
  const [ipQuery, setIpQuery] = useState('203.0.113.88');
  const [lookupResult, setLookupResult] = useState<IpOwnershipProfile | null>(null);
  const [huntQuery, setHuntQuery] = useState(
    dossier.fleet_blast_radius?.queried_indicator ?? '',
  );
  const [huntResult, setHuntResult] = useState<FleetBlastRadius | null>(
    dossier.fleet_blast_radius ?? null,
  );

  useEffect(() => {
    setHuntQuery(dossier.fleet_blast_radius?.queried_indicator ?? '');
    setHuntResult(dossier.fleet_blast_radius ?? null);
  }, [dossier.case.slug, dossier.fleet_blast_radius]);

  const runFleetHunt = async (indicator: string) => {
    try {
      const res = await api.huntFleet(indicator, dossier.case.slug);
      setHuntResult(res);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Fleet search failed');
    }
  };

  const runIpLookup = async (targetIp: string) => {
    try {
      const profile = await api.lookupIp(targetIp);
      setLookupResult(profile);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Invalid IP address');
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div className="two-col-stage">
        {/* Left: Plain-English Network, DNS & IP Ownership */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
          <section className="story-card" aria-label="Network & DNS Activity">
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 12 }}>
              <Radio size={18} color="var(--brand)" />
              <h2 style={{ margin: 0, fontSize: '1.06rem' }}>Internet &amp; DNS Connections</h2>
            </div>

            {network.beacons.length === 0 && network.dns_analysis.length === 0 ? (
              <div className="soft-box" style={{ background: 'var(--safe-soft)' }}>
                <strong style={{ color: 'var(--safe)' }}>No External Network Traffic</strong>
                <div style={{ fontSize: '0.86rem', color: 'var(--muted)' }}>
                  No outbound callbacks or suspicious DNS lookups occurred during this case.
                </div>
              </div>
            ) : (
              <div style={{ display: 'grid', gap: 10 }}>
                {network.beacons.map((b, i) => (
                  <div
                    key={i}
                    className="soft-box"
                    style={{
                      background: b.is_periodic_beacon ? 'var(--danger-soft)' : undefined,
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                      <span className={`pill ${b.is_periodic_beacon ? 'pill-danger' : 'pill-brand'}`}>
                        {b.is_periodic_beacon
                          ? 'Automated Heartbeat (C2 Beacon)'
                          : 'Single Outbound Connection'}
                      </span>
                      <span className="pill mono">{b.callback_count} check-ins</span>
                    </div>
                    <div style={{ fontWeight: 700, fontSize: '0.91rem' }}>
                      {b.process_image} → {b.dest_ip.replaceAll('.', '[.]')}:{b.dest_port}
                    </div>
                    {b.ip_profile && (
                      <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
                        <span className={`pill ${riskPillForHosting(b.ip_profile.hosting_risk)}`}>
                          <Building2 size={12} /> Owner: {b.ip_profile.owner_org}
                        </span>
                        <span className="pill">
                          <MapPin size={12} /> {b.ip_profile.city}, {b.ip_profile.country_code} ·{' '}
                          {b.ip_profile.asn}
                        </span>
                      </div>
                    )}
                    <div style={{ fontSize: '0.84rem', color: 'var(--muted)' }}>
                      {b.is_periodic_beacon
                        ? `Checked in ${b.callback_count} times every ~${b.mean_interval_seconds} seconds (jitter score CV = ${b.jitter_cv}). Steady heartbeat timers strongly indicate remote attacker control.`
                        : `Connected to port ${b.dest_port} and sent ${b.total_bytes_out} bytes.`}
                    </div>
                  </div>
                ))}

                {network.dns_analysis.map((d) => (
                  <div
                    key={d.base_domain}
                    className="soft-box"
                    style={{
                      background: d.is_tunnel_or_dga ? 'var(--danger-soft)' : undefined,
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                      <span className={`pill ${d.is_tunnel_or_dga ? 'pill-danger' : 'pill-safe'}`}>
                        {d.is_tunnel_or_dga
                          ? 'Hidden Data Leak Over DNS'
                          : 'Normal Domain Lookup'}
                      </span>
                      <span className="pill mono">Entropy: {d.max_entropy} bits/char</span>
                    </div>
                    <div style={{ fontWeight: 700, fontSize: '0.91rem' }}>
                      {d.base_domain.replaceAll('.', '[.]')}
                    </div>
                    <div style={{ fontSize: '0.84rem', color: 'var(--muted)' }}>
                      {d.is_tunnel_or_dga
                        ? `Sent ${d.query_count} lookups packed with random-looking encoded text — a common trick for sneaking stolen data past firewalls.`
                        : `Standard domain name resolution (${d.query_count} lookup).`}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>

          {/* Interactive On-Demand IP Owner & ASN Lookup Card */}
          <section className="story-card" aria-label="Quick IP Owner and WHOIS Lookup">
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 6 }}>
              <Building2 size={18} color="var(--brand)" />
              <h2 style={{ margin: 0, fontSize: '1.05rem' }}>Quick IP Owner &amp; Network Lookup</h2>
            </div>
            <p style={{ margin: '0 0 12px', fontSize: '0.84rem', color: 'var(--muted)' }}>
              Check who owns any IP address (WHOIS organization, ASN, CIDR block, country, and
              hosting type). Accepts normal or defanged (<code className="mono">[.]</code>) IPs.
            </p>

            <form
              style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 10 }}
              onSubmit={(e) => {
                e.preventDefault();
                void runIpLookup(ipQuery);
              }}
            >
              <input
                className="input mono"
                style={{ flex: 1 }}
                value={ipQuery}
                onChange={(e) => setIpQuery(e.target.value)}
                placeholder="Enter IP (e.g. 198.51.100.42, 52.14.88.10, 8.8.8.8)"
                aria-label="IP address to inspect"
              />
              <button type="submit" className="btn btn-primary">
                <Search size={14} /> Check Owner
              </button>
            </form>

            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: lookupResult ? 12 : 0 }}>
              {['198.51.100.42', '203.0.113.88', '167.89.101.45', '52.14.88.10', '8.8.8.8'].map(
                (sample) => (
                  <button
                    key={sample}
                    type="button"
                    className="btn mono"
                    style={{ padding: '3px 9px', fontSize: '0.74rem' }}
                    onClick={() => {
                      setIpQuery(sample);
                      void runIpLookup(sample);
                    }}
                  >
                    {sample}
                  </button>
                ),
              )}
            </div>

            {lookupResult && (
              <div className="soft-box">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <div>
                    <strong style={{ fontSize: '0.95rem' }}>{lookupResult.owner_org}</strong>
                    <div style={{ fontSize: '0.8rem', color: 'var(--muted)' }}>
                      {lookupResult.isp}
                    </div>
                  </div>
                  <span className={`pill ${riskPillForHosting(lookupResult.hosting_risk)}`}>
                    {lookupResult.infra_type}
                  </span>
                </div>

                <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                  <span className="pill mono">{lookupResult.defanged_ip}</span>
                  <span className="pill mono">
                    {lookupResult.asn} · {lookupResult.cidr_block} ({lookupResult.rir})
                  </span>
                  <span className="pill">
                    <MapPin size={12} /> {lookupResult.city}, {lookupResult.country}
                  </span>
                </div>

                <div style={{ fontSize: '0.83rem', color: 'var(--muted)' }}>
                  <strong>Analyst Takeaway:</strong> {lookupResult.analyst_insight}
                </div>

                <details className="tech-disclosure">
                  <summary>Show Reverse DNS (PTR) &amp; Network Abuse Contact</summary>
                  <div className="mono" style={{ fontSize: '0.75rem', display: 'grid', gap: 3 }}>
                    <div>PTR Record: {lookupResult.ptr_record}</div>
                    <div>Abuse Contact: {lookupResult.abuse_contact}</div>
                  </div>
                </details>
              </div>
            )}
          </section>

          {/* Did Anyone Else Get Hit? (Fleet & Inbox Blast-Radius Check) */}
          <section className="story-card" aria-label="Did Anyone Else Get Hit">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap', marginBottom: 6 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <Users size={18} color="var(--brand)" />
                <h2 style={{ margin: 0, fontSize: '1.05rem' }}>
                  Did Anyone Else Get Hit? (Fleet Scope)
                </h2>
              </div>
              {huntResult && huntResult.unopened_mailboxes_to_purge > 0 && (
                <span className="pill pill-warn">
                  {huntResult.unopened_mailboxes_to_purge} unread inbox(es) to purge
                </span>
              )}
            </div>
            <p style={{ margin: '0 0 12px', fontSize: '0.84rem', color: 'var(--muted)' }}>
              Search company mail gateways, endpoint logs, and other cases to see if other
              employees received the same lure or contacted the same domain/IP.
            </p>

            <form
              style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 12 }}
              onSubmit={(e) => {
                e.preventDefault();
                if (huntQuery.trim()) void runFleetHunt(huntQuery);
              }}
            >
              <input
                className="input mono"
                style={{ flex: 1 }}
                value={huntQuery}
                onChange={(e) => setHuntQuery(e.target.value)}
                placeholder="Search sender domain, IP, or C2 host across fleet…"
                aria-label="Fleet indicator search"
              />
              <button type="submit" className="btn">
                <Search size={14} /> Check Fleet Scope
              </button>
            </form>

            {huntResult && (
              <div className="soft-box">
                <div style={{ fontSize: '0.84rem', color: 'var(--muted)' }}>
                  <strong>Scope Summary ({huntResult.defanged_indicator}):</strong>{' '}
                  {huntResult.campaign_note}
                </div>

                {huntResult.mailbox_hits.length > 0 && (
                  <div style={{ display: 'grid', gap: 6, marginTop: 4 }}>
                    <div style={{ fontSize: '0.77rem', fontWeight: 750, color: 'var(--muted)' }}>
                      TARGETED EMPLOYEE MAILBOXES ({huntResult.mailbox_hits.length})
                    </div>
                    {huntResult.mailbox_hits.map((m) => (
                      <div
                        key={m.recipient}
                        style={{
                          padding: '8px 10px',
                          borderRadius: 9,
                          background: 'var(--surface)',
                          border: '1px solid var(--border)',
                          display: 'flex',
                          justifyContent: 'space-between',
                          alignItems: 'center',
                          gap: 8,
                          flexWrap: 'wrap',
                          fontSize: '0.81rem',
                        }}
                      >
                        <div>
                          <strong>{m.recipient}</strong>{' '}
                          <span className="mono" style={{ fontSize: '0.75rem', color: 'var(--muted)' }}>
                            ({m.host_name})
                          </span>
                        </div>
                        <span
                          className={`pill ${
                            m.delivery_state === 'opened_and_executed' ||
                            m.delivery_state === 'link_clicked'
                              ? 'pill-danger'
                              : m.delivery_state === 'delivered_unopened'
                                ? 'pill-warn'
                                : 'pill-safe'
                          }`}
                        >
                          {m.plain_status}
                        </span>
                      </div>
                    ))}
                  </div>
                )}

                {huntResult.related_cases.length > 0 && (
                  <div style={{ fontSize: '0.81rem', marginTop: 4 }}>
                    <strong>Also seen in Casebook:</strong>{' '}
                    {huntResult.related_cases.map((rc) => rc.case_number).join(', ')}
                  </div>
                )}
              </div>
            )}
          </section>
        </div>

        {/* Right: Safe-to-Copy Defanged Indicators with IP Ownership Insight */}
        <section className="story-card" aria-label="Safe-to-Copy Indicators">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, marginBottom: 6 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <Globe size={18} color="var(--brand)" />
              <h2 style={{ margin: 0, fontSize: '1.06rem' }}>Safe-to-Copy Indicators (IOCs)</h2>
            </div>
            <span className="pill">{iocs.length} found</span>
          </div>
          <p style={{ margin: '0 0 14px', fontSize: '0.84rem', color: 'var(--muted)' }}>
            All links and addresses are automatically defanged (<code className="mono">[.]</code>,{' '}
            <code className="mono">hxxps://</code>) and enriched with owner &amp; threat context.
          </p>

          <div style={{ display: 'grid', gap: 9 }}>
            {iocs.map((ioc) => {
              const v = friendlyVerdict(ioc.verdict);
              const ipp = ioc.ip_profile;
              return (
                <div key={`${ioc.ioc_type}-${ioc.raw_value}`} className="soft-box">
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                    <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
                      <span className={`pill ${v.cls}`}>{v.label}</span>
                      <span className="pill mono">{ioc.ioc_type}</span>
                    </div>
                    <div style={{ display: 'flex', gap: 6 }}>
                      <button
                        type="button"
                        className="btn"
                        style={{ padding: '4px 10px', fontSize: '0.76rem' }}
                        onClick={() => {
                          void navigator.clipboard.writeText(ioc.defanged_value);
                          onNotify(`Copied safe indicator: ${ioc.defanged_value}`);
                        }}
                      >
                        <Copy size={12} /> Copy
                      </button>
                      <button
                        type="button"
                        className="btn"
                        style={{ padding: '4px 9px', fontSize: '0.76rem' }}
                        onClick={() =>
                          void onPin({
                            artifact_type: 'ioc',
                            label: `${ioc.ioc_type.toUpperCase()}: ${ioc.defanged_value}`,
                            content_excerpt: ipp
                              ? `${ioc.defanged_value} | Owner: ${ipp.owner_org} (${ipp.asn}, ${ipp.city}, ${ipp.country_code}) | ${v.label}`
                              : `${ioc.defanged_value} (${v.label} — ${ioc.threat_family})`,
                            note: ioc.local_context,
                          })
                        }
                      >
                        <BookmarkPlus size={13} />
                      </button>
                    </div>
                  </div>

                  <div className="mono" style={{ fontSize: '0.83rem', fontWeight: 700 }}>
                    {ioc.defanged_value}
                  </div>

                  {ipp && (
                    <div
                      style={{
                        padding: '8px 10px',
                        borderRadius: 9,
                        background: 'var(--surface)',
                        border: '1px solid var(--border)',
                        display: 'grid',
                        gap: 4,
                        fontSize: '0.8rem',
                      }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                        <span>
                          <Building2
                            size={13}
                            color="var(--brand)"
                            style={{ verticalAlign: 'text-bottom', marginRight: 5 }}
                          />
                          <strong>Owner:</strong> {ipp.owner_org}
                        </span>
                        <span className="mono" style={{ fontSize: '0.74rem', color: 'var(--muted)' }}>
                          {ipp.asn} · {ipp.city}, {ipp.country_code}
                        </span>
                      </div>
                      <div style={{ fontSize: '0.78rem', color: 'var(--muted)' }}>
                        {ipp.analyst_insight}
                      </div>
                    </div>
                  )}

                  <div style={{ fontSize: '0.8rem', color: 'var(--muted)' }}>
                    {ioc.threat_family} · {ioc.local_context}
                  </div>
                </div>
              );
            })}
          </div>
        </section>
      </div>
    </div>
  );
}

interface ResponseAndSignoffStepProps {
  dossier: ActiveDossier;
  notesDraft: string;
  onNotesChange: (v: string) => void;
  onSaveDisposition: (payload: {
    status?: string;
    disposition?: string;
    analyst_notes?: string;
  }) => Promise<void>;
  onContain: (actionType: string, target: string) => Promise<void>;
  onVerifyCustody: () => Promise<void>;
  onOpenExport: () => Promise<void>;
  onNotify: (msg: string) => void;
}

export function ResponseAndSignoffStep({
  dossier,
  notesDraft,
  onNotesChange,
  onSaveDisposition,
  onContain,
  onVerifyCustody,
  onOpenExport,
  onNotify,
}: ResponseAndSignoffStepProps) {
  const { recommended_playbooks, evidence_locker, custody_status, analyst_guidance } = dossier;
  const [checkedFollowups, setCheckedFollowups] = useState<Record<number, boolean>>({});

  return (
    <div className="two-col-stage">
      {/* Left: Prioritized Analyst Action Playbook & Sign-Off */}
      <section className="story-card" aria-label="Recommended Response & Case Sign-Off">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 10 }}>
          <Zap size={18} color="var(--brand)" />
          <h2 style={{ margin: 0, fontSize: '1.08rem' }}>
            1. Prioritized Analyst Action Playbook
          </h2>
        </div>

        {/* Common Analyst Mistake to Avoid */}
        {analyst_guidance?.avoid_mistake && (
          <div
            className="soft-box"
            style={{
              background: 'var(--warn-soft)',
              borderColor: 'color-mix(in srgb, var(--warn) 35%, var(--border))',
              marginBottom: 14,
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: 7, fontWeight: 750, color: 'var(--warn)', fontSize: '0.86rem' }}>
              <AlertOctagon size={15} /> Common Analyst Mistake to Avoid
            </div>
            <div style={{ fontSize: '0.84rem', color: 'var(--text)' }}>
              {analyst_guidance.avoid_mistake}
            </div>
          </div>
        )}

        {recommended_playbooks.length === 0 ? (
          <div className="soft-box" style={{ background: 'var(--safe-soft)', marginBottom: 18 }}>
            <strong style={{ color: 'var(--safe)' }}>No Containment Needed</strong>
            <div style={{ fontSize: '0.85rem', color: 'var(--muted)' }}>
              This case appears benign — you can mark it as Authorized / Safe below.
            </div>
          </div>
        ) : (
          <div style={{ display: 'grid', gap: 11, marginBottom: 18 }}>
            {recommended_playbooks.map((pb, idx) => {
              const alreadyRun = dossier.response_actions.some(
                (a) => a.action_type === pb.action_type && a.target === pb.target,
              );
              const prioNum = pb.priority ?? idx + 1;
              const urgencyCls =
                pb.urgency === 'immediate'
                  ? 'pill-danger'
                  : pb.urgency === 'high'
                    ? 'pill-warn'
                    : 'pill-brand';

              return (
                <div key={`${pb.action_type}-${pb.target}`} className="soft-box">
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                      <span className={`pill ${urgencyCls}`}>Priority #{prioNum}</span>
                      {pb.phase && <span className="pill">{pb.phase}</span>}
                    </div>
                    <button
                      type="button"
                      className={`btn ${alreadyRun ? '' : 'btn-danger'}`}
                      disabled={alreadyRun}
                      onClick={() => void onContain(pb.action_type, pb.target)}
                    >
                      {alreadyRun ? (
                        <>
                          <CheckCircle2 size={14} /> Completed
                        </>
                      ) : (
                        <>
                          <Zap size={14} /> Run Action
                        </>
                      )}
                    </button>
                  </div>

                  <strong style={{ fontSize: '0.94rem' }}>{pb.label}</strong>

                  {pb.why_recommended && (
                    <div style={{ fontSize: '0.83rem', color: 'var(--muted)' }}>
                      <strong>Why do this:</strong> {pb.why_recommended}
                    </div>
                  )}

                  <details className="tech-disclosure">
                    <summary>Show generated security CLI command</summary>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                      <pre className="code-box">{pb.cli_preview}</pre>
                      <button
                        type="button"
                        className="btn"
                        style={{ alignSelf: 'flex-start', padding: '4px 10px', fontSize: '0.75rem' }}
                        onClick={() => {
                          void navigator.clipboard.writeText(pb.cli_preview);
                          onNotify('Copied CLI command');
                        }}
                      >
                        <Copy size={12} /> Copy Command
                      </button>
                    </div>
                  </details>
                </div>
              );
            })}
          </div>
        )}

        {/* Follow-up Eradication & Cleanup Checklist */}
        {(analyst_guidance?.manual_followups.length ?? 0) > 0 && (
          <div style={{ marginBottom: 20 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 7, marginBottom: 8 }}>
              <ClipboardCheck size={17} color="var(--brand)" />
              <strong style={{ fontSize: '0.94rem' }}>
                Follow-Up Cleanup &amp; Recovery Checklist
              </strong>
            </div>
            <div style={{ display: 'grid', gap: 7 }}>
              {analyst_guidance!.manual_followups.map((item, idx) => (
                <label
                  key={idx}
                  className="soft-box"
                  style={{
                    flexDirection: 'row',
                    alignItems: 'flex-start',
                    gap: 10,
                    cursor: 'pointer',
                    padding: '11px 13px',
                  }}
                >
                  <input
                    type="checkbox"
                    checked={Boolean(checkedFollowups[idx])}
                    onChange={(e) =>
                      setCheckedFollowups((m) => ({ ...m, [idx]: e.target.checked }))
                    }
                    style={{ marginTop: 3 }}
                  />
                  <span
                    style={{
                      fontSize: '0.84rem',
                      textDecoration: checkedFollowups[idx] ? 'line-through' : 'none',
                      color: checkedFollowups[idx] ? 'var(--muted)' : 'var(--text)',
                    }}
                  >
                    {item}
                  </span>
                </label>
              ))}
            </div>
          </div>
        )}

        <h2 style={{ margin: '0 0 10px', fontSize: '1.04rem' }}>2. Final Analyst Sign-Off</h2>
        <div className="soft-box" style={{ gap: 12 }}>
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 200px), 1fr))',
              gap: 10,
            }}
          >
            <label style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
              <span style={{ fontSize: '0.78rem', fontWeight: 700, color: 'var(--muted)' }}>
                Investigation Conclusion
              </span>
              <select
                className="select"
                value={dossier.case.disposition}
                onChange={(e) => void onSaveDisposition({ disposition: e.target.value })}
              >
                <option value="undetermined">Still Investigating (Undetermined)</option>
                <option value="true_positive_contained">Confirmed Attack — Contained</option>
                <option value="true_positive_escalated">Confirmed Attack — Escalated</option>
                <option value="benign_true_positive">Authorized Activity (Safe)</option>
                <option value="false_positive_tuned">False Alarm — Rule Tuned</option>
              </select>
            </label>

            <label style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
              <span style={{ fontSize: '0.78rem', fontWeight: 700, color: 'var(--muted)' }}>
                Case Status
              </span>
              <select
                className="select"
                value={dossier.case.status}
                onChange={(e) => void onSaveDisposition({ status: e.target.value })}
              >
                <option value="open">Open</option>
                <option value="investigating">In Progress</option>
                <option value="contained">Contained</option>
                <option value="closed">Closed</option>
              </select>
            </label>
          </div>

          <label style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
            <span style={{ fontSize: '0.78rem', fontWeight: 700, color: 'var(--muted)' }}>
              Analyst Summary Notes
            </span>
            <textarea
              className="textarea"
              rows={3}
              placeholder="Write a brief summary of what happened and what actions you took…"
              value={notesDraft}
              onChange={(e) => onNotesChange(e.target.value)}
            />
          </label>

          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <button
              type="button"
              className="btn btn-primary"
              disabled={notesDraft === dossier.case.analyst_notes}
              onClick={() => void onSaveDisposition({ analyst_notes: notesDraft })}
            >
              Save Case Notes
            </button>
            <button type="button" className="btn" onClick={() => void onOpenExport()}>
              <FileText size={14} /> Export Post-Mortem &amp; STIX 2.1
            </button>
          </div>
        </div>
      </section>

      {/* Right: Saved Evidence Locker + Unified Timeline & SLA Scorecard */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
        <section className="story-card" aria-label="Saved Evidence Locker">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap', marginBottom: 8 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <ShieldCheck size={19} color="var(--safe)" />
              <h2 style={{ margin: 0, fontSize: '1.06rem' }}>Saved Evidence Locker</h2>
            </div>
            <button
              type="button"
              className="btn"
              style={{ padding: '5px 11px', fontSize: '0.78rem' }}
              onClick={() => void onVerifyCustody()}
            >
              <Lock size={13} /> Verify SHA-256 Chain
            </button>
          </div>

          <p style={{ margin: '0 0 14px', fontSize: '0.84rem', color: 'var(--muted)' }}>
            Every saved clue is sealed with a cryptographic SHA-256 chain so you can prove evidence
            was never altered.
          </p>

          <div style={{ marginBottom: 12 }}>
            <span className={`pill ${custody_status.valid ? 'pill-safe' : 'pill-danger'}`}>
              {custody_status.valid
                ? `Tamper-Proof Chain Verified (${custody_status.entry_count} items)`
                : `Tamper Warning at Item #${custody_status.broken_at_seq}`}
            </span>
          </div>

          <div style={{ display: 'grid', gap: 9 }}>
            {evidence_locker.length === 0 ? (
              <div className="soft-box" style={{ color: 'var(--muted)', fontSize: '0.85rem' }}>
                No clues saved yet. Click <strong>Save to Evidence</strong> on any email, program,
                or indicator in Steps 1–3.
              </div>
            ) : (
              evidence_locker.map((blk) => (
                <div key={blk.seq} className="soft-box">
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                    <strong>
                      #{blk.seq} · {blk.label}
                    </strong>
                    <span className="pill">{blk.artifact_type.replaceAll('_', ' ')}</span>
                  </div>
                  {blk.note && (
                    <div style={{ fontSize: '0.82rem', color: 'var(--muted)' }}>{blk.note}</div>
                  )}
                  <details className="tech-disclosure">
                    <summary>Show artifact &amp; SHA-256 custody hash</summary>
                    <div className="mono" style={{ fontSize: '0.73rem', display: 'grid', gap: 4 }}>
                      <div>{blk.content_excerpt}</div>
                      <div style={{ color: 'var(--muted)' }}>Chain: {blk.chain_hash}</div>
                    </div>
                  </details>
                </div>
              ))
            )}
          </div>
        </section>

        {/* Unified Chronological Incident Timeline & SOC SLA Scorecard */}
        {dossier.timeline && dossier.sla && (
          <section className="story-card" aria-label="Start-to-Finish Timeline & SLA Metrics">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap', marginBottom: 10 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <Clock size={18} color="var(--brand)" />
                <h2 style={{ margin: 0, fontSize: '1.05rem' }}>
                  Incident Timeline &amp; SOC Metrics
                </h2>
              </div>
              <span
                className={`pill ${
                  dossier.sla.sla_status === 'within_sla' ||
                  dossier.sla.sla_status === 'not_applicable_benign'
                    ? 'pill-safe'
                    : 'pill-brand'
                }`}
              >
                {dossier.sla.sla_label}
              </span>
            </div>

            <div
              style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 130px), 1fr))',
                gap: 8,
                marginBottom: 14,
              }}
            >
              <div className="soft-box" style={{ padding: '10px 12px', gap: 2 }}>
                <span style={{ fontSize: '0.72rem', fontWeight: 700, color: 'var(--muted)' }}>
                  TIME TO DETECT (MTTD)
                </span>
                <strong className="tabular" style={{ fontSize: '1.05rem' }}>
                  {dossier.sla.mttd_display}
                </strong>
              </div>
              <div className="soft-box" style={{ padding: '10px 12px', gap: 2 }}>
                <span style={{ fontSize: '0.72rem', fontWeight: 700, color: 'var(--muted)' }}>
                  TIME TO CONTAIN (MTTC)
                </span>
                <strong className="tabular" style={{ fontSize: '1.05rem' }}>
                  {dossier.sla.mttc_display}
                </strong>
              </div>
              <div className="soft-box" style={{ padding: '10px 12px', gap: 2 }}>
                <span style={{ fontSize: '0.72rem', fontWeight: 700, color: 'var(--muted)' }}>
                  SOC TARGET SLA
                </span>
                <strong className="tabular" style={{ fontSize: '1.05rem' }}>
                  {dossier.sla.target_minutes}m
                </strong>
              </div>
            </div>

            <div style={{ display: 'grid', gap: 8 }}>
              {dossier.timeline.map((ev, idx) => (
                <div
                  key={`${ev.timestamp}-${idx}`}
                  className="soft-box"
                  style={{ padding: '10px 12px', gap: 3 }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                    <span
                      className={`pill ${
                        ev.kind === 'danger'
                          ? 'pill-danger'
                          : ev.kind === 'warning'
                            ? 'pill-warn'
                            : ev.kind === 'safe'
                              ? 'pill-safe'
                              : 'pill-brand'
                      }`}
                    >
                      {ev.stage}
                    </span>
                    <span className="mono tabular" style={{ fontSize: '0.74rem', color: 'var(--muted)' }}>
                      {ev.timestamp.slice(11, 19)} UTC
                    </span>
                  </div>
                  <strong style={{ fontSize: '0.86rem' }}>{ev.title}</strong>
                  <div style={{ fontSize: '0.79rem', color: 'var(--muted)' }}>{ev.detail}</div>
                </div>
              ))}
            </div>
          </section>
        )}
      </div>
    </div>
  );
}
