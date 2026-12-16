import { Copy, Link2, Lock, Pin, Radio, ShieldCheck, Zap } from 'lucide-react';
import type { ActiveDossier } from '../types/casebook';

interface EvidenceLockerRailProps {
  dossier: ActiveDossier;
  onPin: (payload: {
    artifact_type: string;
    label: string;
    content_excerpt: string;
    note?: string;
  }) => Promise<void>;
  onContain: (actionType: string, target: string) => Promise<void>;
  onVerifyCustody: () => Promise<void>;
  onNotify: (msg: string) => void;
}

function iocBadgeClass(verdict: string) {
  if (verdict === 'malicious') return 'badge-rose';
  if (verdict === 'suspicious') return 'badge-amber';
  if (verdict === 'benign_known') return 'badge-teal';
  return 'badge-cobalt';
}

export function EvidenceLockerRail({
  dossier,
  onPin,
  onContain,
  onVerifyCustody,
  onNotify,
}: EvidenceLockerRailProps) {
  const { network, iocs, recommended_playbooks, evidence_locker, custody_status } = dossier;

  return (
    <section
      className="forensic-pane"
      aria-label="Network C2, Defanged IOCs & SHA-256 Chain-of-Custody Locker"
    >
      <div className="pane-header">
        <div>
          <div className="pane-step-badge">STAGE III · C2, IOCS &amp; CUSTODY</div>
          <h2 className="pane-title">C2 Telemetry &amp; Evidence Locker</h2>
        </div>
        <button
          type="button"
          className="btn"
          style={{ padding: '4px 8px', fontSize: '0.71rem' }}
          onClick={() => void onVerifyCustody()}
        >
          <Lock size={12} /> Verify SHA-256
        </button>
      </div>

      <div className="pane-body">
        {/* C2 Periodicity & DNS Shannon Entropy */}
        {(network.beacons.length > 0 || network.dns_analysis.length > 0) && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            <div className="kpi-lbl">C2 JITTER (CV = σ/μ) &amp; DNS SHANNON ENTROPY</div>
            {network.beacons.map((b, idx) => (
              <div key={idx} className="sub-card">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                  <span className={`badge ${b.is_periodic_beacon ? 'badge-rose' : ''}`}>
                    <Radio size={11} />{' '}
                    {b.is_periodic_beacon ? 'PERIODIC C2 BEACON' : 'OUTBOUND EGRESS'}
                  </span>
                  <span className="mono tabular" style={{ fontSize: '0.71rem', fontWeight: 700 }}>
                    CV = {b.jitter_cv}
                  </span>
                </div>
                <div className="mono" style={{ fontSize: '0.73rem' }}>
                  <strong>{b.process_image}</strong> → {b.dest_ip.replaceAll('.', '[.]')}:
                  {b.dest_port} ({b.callback_count}x @ {b.mean_interval_seconds}s mean)
                </div>
              </div>
            ))}

            {network.dns_analysis.map((d) => (
              <div key={d.base_domain} className="sub-card">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                  <span className={`badge ${d.is_tunnel_or_dga ? 'badge-rose' : 'badge-teal'}`}>
                    {d.is_tunnel_or_dga ? 'DNS TUNNEL / EXFIL' : 'STANDARD DNS'}
                  </span>
                  <span className="mono tabular" style={{ fontSize: '0.71rem', fontWeight: 700 }}>
                    H = {d.max_entropy} bits/char
                  </span>
                </div>
                <div className="mono" style={{ fontSize: '0.72rem', color: 'var(--muted)' }}>
                  {d.base_domain.replaceAll('.', '[.]')} ({d.query_count} queries)
                </div>
              </div>
            ))}
          </div>
        )}

        {/* Recommended Containment Playbooks */}
        {recommended_playbooks.length > 0 && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            <div className="kpi-lbl">RECOMMENDED CONTAINMENT PLAYBOOKS</div>
            {recommended_playbooks.map((pb) => {
              const alreadyRun = dossier.response_actions.some(
                (a) => a.action_type === pb.action_type && a.target === pb.target,
              );
              return (
                <div key={`${pb.action_type}-${pb.target}`} className="sub-card">
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                    <strong style={{ fontSize: '0.78rem' }}>{pb.label}</strong>
                    <div style={{ display: 'flex', gap: 5 }}>
                      <button
                        type="button"
                        className="btn"
                        style={{ padding: '3px 7px', fontSize: '0.69rem' }}
                        onClick={() => {
                          void navigator.clipboard.writeText(pb.cli_preview);
                          onNotify('Copied containment CLI command');
                        }}
                      >
                        <Copy size={11} /> CLI
                      </button>
                      <button
                        type="button"
                        className={`btn ${alreadyRun ? '' : 'btn-rose'}`}
                        style={{ padding: '3px 8px', fontSize: '0.69rem' }}
                        disabled={alreadyRun}
                        onClick={() => void onContain(pb.action_type, pb.target)}
                      >
                        <Zap size={11} /> {alreadyRun ? 'Executed' : 'Contain'}
                      </button>
                    </div>
                  </div>
                  <div className="mono" style={{ fontSize: '0.68rem', color: 'var(--muted)' }}>
                    {pb.cli_preview}
                  </div>
                </div>
              );
            })}
          </div>
        )}

        {/* Defanged IOCs & Threat Intel */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
          <div className="kpi-lbl">DEFANGED IOCS &amp; THREAT INTEL ({iocs.length})</div>
          {iocs.map((ioc) => (
            <div key={`${ioc.ioc_type}-${ioc.raw_value}`} className="sub-card">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                <div style={{ display: 'flex', gap: 5, flexWrap: 'wrap', alignItems: 'center' }}>
                  <span className="badge mono">{ioc.ioc_type}</span>
                  <span className={`badge ${iocBadgeClass(ioc.verdict)}`}>
                    {ioc.verdict.replaceAll('_', ' ')}
                    {ioc.confidence > 0 ? ` · ${ioc.confidence}%` : ''}
                  </span>
                </div>
                <div style={{ display: 'flex', gap: 4 }}>
                  <button
                    type="button"
                    className="btn"
                    style={{ padding: '2px 6px', fontSize: '0.68rem' }}
                    onClick={() => {
                      void navigator.clipboard.writeText(ioc.defanged_value);
                      onNotify(`Copied defanged IOC: ${ioc.defanged_value}`);
                    }}
                  >
                    <Copy size={10} /> Copy
                  </button>
                  <button
                    type="button"
                    className="btn"
                    style={{ padding: '2px 6px', fontSize: '0.68rem' }}
                    onClick={() =>
                      void onPin({
                        artifact_type: 'ioc',
                        label: `${ioc.ioc_type.toUpperCase()} ${ioc.defanged_value}`,
                        content_excerpt: `${ioc.defanged_value} | ${ioc.verdict} (${ioc.threat_family})`,
                        note: ioc.local_context,
                      })
                    }
                  >
                    <Pin size={10} />
                  </button>
                </div>
              </div>
              <div className="mono" style={{ fontSize: '0.73rem', fontWeight: 700 }}>
                {ioc.defanged_value}
              </div>
              <div style={{ fontSize: '0.71rem', color: 'var(--muted)' }}>
                {ioc.threat_family} · {ioc.local_context}
              </div>
            </div>
          ))}
        </div>

        {/* SHA-256 Chain-of-Custody Evidence Locker */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
            <span className="kpi-lbl">SHA-256 CHAIN-OF-CUSTODY LOCKER</span>
            <span className={`badge ${custody_status.valid ? 'badge-teal' : 'badge-rose'}`}>
              <Link2 size={10} />{' '}
              {custody_status.valid
                ? `INTACT · ${custody_status.entry_count} BLOCKS`
                : `TAMPERED (#${custody_status.broken_at_seq})`}
            </span>
          </div>

          {evidence_locker.length === 0 ? (
            <div className="sub-card" style={{ fontSize: '0.76rem', color: 'var(--muted)' }}>
              No pinned artifacts yet — click Pin on any header, process, or IOC to seal it into
              the SHA-256 chain of custody.
            </div>
          ) : (
            evidence_locker.map((blk) => (
              <div key={blk.seq} className="sub-card">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                  <span className="badge badge-cobalt mono">
                    BLOCK #{blk.seq} · {blk.artifact_type}
                  </span>
                  <ShieldCheck size={13} color="var(--teal)" />
                </div>
                <strong style={{ fontSize: '0.77rem' }}>{blk.label}</strong>
                <div className="mono" style={{ fontSize: '0.68rem', color: 'var(--muted)' }}>
                  CHAIN #{blk.chain_hash.slice(0, 18)}…
                </div>
              </div>
            ))
          )}
        </div>
      </div>
    </section>
  );
}
