import { useState } from 'react';
import { AlertTriangle, CheckCircle2, Link2, Mail, Paperclip, Pin } from 'lucide-react';
import type { EmailDissection } from '../types/casebook';

interface EmailDissectorPaneProps {
  email: EmailDissection;
  onPin: (payload: {
    artifact_type: string;
    label: string;
    content_excerpt: string;
    note?: string;
  }) => Promise<void>;
}

function authBadgeClass(res: string) {
  if (res === 'pass') return 'badge-teal';
  if (res === 'fail') return 'badge-rose';
  if (res === 'softfail') return 'badge-amber';
  return '';
}

export function EmailDissectorPane({ email, onPin }: EmailDissectorPaneProps) {
  const [showHops, setShowHops] = useState(false);

  if (!email.present) {
    return (
      <section className="forensic-pane" aria-label="Phishing & MIME Dissector">
        <div className="pane-header">
          <div>
            <div className="pane-step-badge">STAGE I · EMAIL &amp; LURE</div>
            <h2 className="pane-title">RFC 5322 MIME Dissector</h2>
          </div>
        </div>
        <div className="pane-body" style={{ color: 'var(--muted)', fontSize: '0.82rem' }}>
          No raw `.eml` artifact attached to this endpoint-only case.
        </div>
      </section>
    );
  }

  return (
    <section className="forensic-pane" aria-label="Phishing & MIME Dissector">
      <div className="pane-header">
        <div>
          <div className="pane-step-badge">STAGE I · EMAIL &amp; LURE</div>
          <h2 className="pane-title">RFC 5322 MIME Dissector</h2>
        </div>
        <button
          type="button"
          className="btn"
          style={{ padding: '4px 8px', fontSize: '0.71rem' }}
          onClick={() =>
            void onPin({
              artifact_type: 'email_header',
              label: `Email Header (${email.from_addr})`,
              content_excerpt: `Subject: ${email.subject} | From: ${email.from_addr} | Reply-To: ${email.reply_to_addr || 'none'} | SPF=${email.authentication.spf} DKIM=${email.authentication.dkim} DMARC=${email.authentication.dmarc}`,
              note: `Raw .eml SHA-256: ${email.raw_sha256}`,
            })
          }
        >
          <Pin size={12} /> Pin Header
        </button>
      </div>

      <div className="pane-body">
        {/* SPF / DKIM / DMARC Seal Strip */}
        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
          <span className={`badge mono ${authBadgeClass(email.authentication.spf)}`}>
            SPF: {email.authentication.spf}
          </span>
          <span className={`badge mono ${authBadgeClass(email.authentication.dkim)}`}>
            DKIM: {email.authentication.dkim}
          </span>
          <span className={`badge mono ${authBadgeClass(email.authentication.dmarc)}`}>
            DMARC: {email.authentication.dmarc}
          </span>
          {email.lookalike.is_lookalike && (
            <span className="badge badge-rose">
              HOMOGLYPH / TYPOSQUAT ({email.lookalike.impersonated_brand})
            </span>
          )}
        </div>

        {/* Envelope & Header Card */}
        <div className="sub-card">
          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <Mail size={14} color="var(--cobalt)" />
            <strong style={{ fontSize: '0.84rem' }}>{email.subject}</strong>
          </div>
          <div className="mono" style={{ fontSize: '0.73rem', display: 'grid', gap: 3 }}>
            <div>
              <span style={{ color: 'var(--muted)' }}>From:</span>{' '}
              <strong>{email.from_display ? `${email.from_display} ` : ''}</strong>
              &lt;{email.from_addr}&gt;
            </div>
            {email.reply_to_addr && (
              <div>
                <span style={{ color: 'var(--muted)' }}>Reply-To:</span>{' '}
                <span
                  style={{
                    color:
                      email.reply_to_domain !== email.from_domain ? 'var(--rose)' : 'inherit',
                    fontWeight: email.reply_to_domain !== email.from_domain ? 700 : 400,
                  }}
                >
                  {email.reply_to_addr}
                </span>
              </div>
            )}
            {email.return_path_addr && (
              <div>
                <span style={{ color: 'var(--muted)' }}>Return-Path:</span>{' '}
                {email.return_path_addr}
              </div>
            )}
            <div>
              <span style={{ color: 'var(--muted)' }}>To:</span> {email.to_addr}
            </div>
          </div>
        </div>

        {/* Phishing Anomaly Callouts */}
        {email.phishing_signals.length > 0 ? (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            {email.phishing_signals.map((sig, i) => (
              <div
                key={`${sig.code}-${i}`}
                style={{
                  padding: '8px 10px',
                  borderRadius: 6,
                  background:
                    sig.severity === 'critical' || sig.severity === 'high'
                      ? 'color-mix(in srgb, var(--rose) 10%, var(--surface-alt))'
                      : 'color-mix(in srgb, var(--amber) 10%, var(--surface-alt))',
                  border: `1px solid ${
                    sig.severity === 'critical' || sig.severity === 'high'
                      ? 'color-mix(in srgb, var(--rose) 38%, transparent)'
                      : 'color-mix(in srgb, var(--amber) 38%, transparent)'
                  }`,
                  fontSize: '0.76rem',
                  overflowWrap: 'anywhere',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 5, fontWeight: 750 }}>
                  <AlertTriangle
                    size={13}
                    color={
                      sig.severity === 'critical' || sig.severity === 'high'
                        ? 'var(--rose)'
                        : 'var(--amber)'
                    }
                  />
                  <span className="mono">{sig.code}</span>
                </div>
                <div style={{ marginTop: 2, color: 'var(--muted)' }}>{sig.detail}</div>
              </div>
            ))}
          </div>
        ) : (
          <div className="sub-card" style={{ flexDirection: 'row', alignItems: 'center', gap: 8 }}>
            <CheckCircle2 size={15} color="var(--teal)" />
            <span style={{ fontSize: '0.77rem', color: 'var(--muted)' }}>
              Aligned DMARC sender with zero deceptive anchor or attachment anomalies.
            </span>
          </div>
        )}

        {/* HTML Anchor Links */}
        {email.links.length > 0 && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            <div className="kpi-lbl">EXTRACTED HTML ANCHOR TARGETS ({email.links.length})</div>
            {email.links.map((lnk, idx) => (
              <div key={idx} className="sub-card">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                  <span className={`badge ${lnk.deceptive_mismatch ? 'badge-rose' : 'badge-teal'}`}>
                    <Link2 size={11} />{' '}
                    {lnk.deceptive_mismatch ? 'DECEPTIVE MISMATCH' : 'ALIGNED LINK'}
                  </span>
                  <button
                    type="button"
                    className="btn"
                    style={{ padding: '2px 7px', fontSize: '0.68rem' }}
                    onClick={() =>
                      void onPin({
                        artifact_type: 'phishing_link',
                        label: `Anchor Mismatch (${lnk.href_host})`,
                        content_excerpt: `Visible: ${lnk.display_text} -> Actual href: ${lnk.href}`,
                      })
                    }
                  >
                    <Pin size={11} /> Pin
                  </button>
                </div>
                <div className="mono" style={{ fontSize: '0.72rem' }}>
                  <div style={{ color: 'var(--muted)' }}>Visible: {lnk.display_text}</div>
                  <div style={{ color: lnk.deceptive_mismatch ? 'var(--rose)' : 'var(--cobalt)', fontWeight: 650 }}>
                    Target: {lnk.href.replace(/^https?:\/\//i, 'hxxps://')}
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}

        {/* Attachments */}
        {email.attachments.length > 0 && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            <div className="kpi-lbl">MIME ATTACHMENTS &amp; SHA-256 ({email.attachments.length})</div>
            {email.attachments.map((att) => (
              <div key={att.sha256} className="sub-card">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                    <Paperclip size={13} color="var(--violet)" />
                    <strong className="mono" style={{ fontSize: '0.77rem' }}>
                      {att.filename}
                    </strong>
                    <span
                      className={`badge ${
                        att.risk_level === 'high_risk_executable_or_macro'
                          ? 'badge-rose'
                          : 'badge-teal'
                      }`}
                    >
                      {att.double_extension
                        ? 'DOUBLE-EXT LURE'
                        : att.risk_level === 'high_risk_executable_or_macro'
                          ? 'WEAPONIZED EXT'
                          : 'STANDARD'}
                    </span>
                  </div>
                  <button
                    type="button"
                    className="btn"
                    style={{ padding: '2px 7px', fontSize: '0.68rem' }}
                    onClick={() =>
                      void onPin({
                        artifact_type: 'attachment_hash',
                        label: `Attachment ${att.filename}`,
                        content_excerpt: `${att.filename} (${att.size_bytes}B) SHA-256: ${att.sha256}`,
                      })
                    }
                  >
                    <Pin size={11} /> Pin Hash
                  </button>
                </div>
                <div className="mono" style={{ fontSize: '0.69rem', color: 'var(--muted)' }}>
                  SHA-256: {att.sha256}
                </div>
              </div>
            ))}
          </div>
        )}

        {/* Received Hop Waterfall Toggle */}
        {email.received_hops.length > 0 && (
          <div>
            <button
              type="button"
              className="btn"
              style={{ width: '100%', fontSize: '0.73rem' }}
              onClick={() => setShowHops((v) => !v)}
            >
              {showHops ? 'Hide' : 'Inspect'} SMTP Received Hop Waterfall (
              {email.received_hops.length} hops)
            </button>
            {showHops && (
              <div style={{ marginTop: 8, display: 'grid', gap: 6 }}>
                {email.received_hops.map((h) => (
                  <div key={h.hop} className="sub-card mono" style={{ fontSize: '0.7rem' }}>
                    <div>
                      <strong>HOP #{h.hop}:</strong> {h.from_host} → {h.by_host}{' '}
                      {h.ip ? `[${h.ip}]` : ''}
                    </div>
                    {h.timestamp && <div style={{ color: 'var(--muted)' }}>{h.timestamp}</div>}
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    </section>
  );
}
