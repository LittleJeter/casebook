import {
  AlertCircle,
  BookmarkPlus,
  Building2,
  CheckCircle2,
  ExternalLink,
  Mail,
  Paperclip,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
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

const FRIENDLY_SIGNAL_TITLES: Record<string, string> = {
  DMARC_FAIL: 'Sender failed email authentication (DMARC)',
  SPF_ALIGNMENT_ANOMALY: 'Sender server is transitioning SPF alignment',
  LOOKALIKE_SENDER_DOMAIN: 'Lookalike domain pretending to be a trusted brand',
  REPLY_TO_DOMAIN_MISMATCH: 'Replies go to a different, unrelated domain',
  DECEPTIVE_HTML_ANCHOR: 'Clickable link goes somewhere different than what it says',
  LOOKALIKE_PHISHING_URL: 'Link points to a lookalike website',
  HIGH_RISK_ATTACHMENT: 'Attachment can run code or macros when opened',
};

function authPill(label: string, val: string) {
  const cls =
    val === 'pass' ? 'pill-safe' : val === 'fail' ? 'pill-danger' : val === 'softfail' ? 'pill-warn' : '';
  const word =
    val === 'pass' ? 'Passed' : val === 'fail' ? 'Failed' : val === 'softfail' ? 'Soft-Fail' : 'None';
  return (
    <span className={`pill ${cls}`}>
      {val === 'pass' ? <CheckCircle2 size={13} /> : <AlertCircle size={13} />}
      {label}: {word}
    </span>
  );
}

export function EmailDissectorPane({ email, onPin }: EmailDissectorPaneProps) {
  if (!email.present) {
    return (
      <div className="story-card">
        <h2 style={{ margin: '0 0 6px', fontSize: '1.1rem' }}>No Email Attached to This Case</h2>
        <p style={{ margin: 0, color: 'var(--muted)' }}>
          This investigation started directly from endpoint activity rather than a reported email.
          Continue to Step 2 to see what ran on the computer.
        </p>
      </div>
    );
  }

  const isClean = email.phishing_signals.length === 0;
  const externalSenderHop = email.received_hops.find(
    (h) => h.ip_profile && h.ip_profile.hosting_risk !== 'internal_lan',
  );

  return (
    <div className="two-col-stage">
      {/* Left: Familiar, Easy-to-Read Email Preview Card */}
      <section className="story-card" aria-label="Reported Email Preview">
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            gap: 10,
            flexWrap: 'wrap',
            marginBottom: 14,
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <Mail size={18} color="var(--brand)" />
            <h2 style={{ margin: 0, fontSize: '1.06rem' }}>Reported Email Message</h2>
          </div>
          <button
            type="button"
            className="btn"
            onClick={() =>
              void onPin({
                artifact_type: 'email_header',
                label: `Email from ${email.from_addr}`,
                content_excerpt: `Subject: ${email.subject} | From: ${email.from_addr} | DMARC=${email.authentication.dmarc}`,
                note: `Raw .eml SHA-256: ${email.raw_sha256}`,
              })
            }
          >
            <BookmarkPlus size={14} /> Save Email to Evidence
          </button>
        </div>

        <div className="soft-box" style={{ gap: 10 }}>
          <div style={{ fontSize: '1.02rem', fontWeight: 750 }}>{email.subject}</div>

          <div style={{ display: 'grid', gap: 5, fontSize: '0.86rem' }}>
            <div>
              <span style={{ color: 'var(--muted)' }}>From: </span>
              <strong>{email.from_display || email.from_addr}</strong>{' '}
              <span className="mono" style={{ fontSize: '0.8rem', color: 'var(--muted)' }}>
                &lt;{email.from_addr}&gt;
              </span>
            </div>

            {email.reply_to_addr && (
              <div>
                <span style={{ color: 'var(--muted)' }}>Reply-To: </span>
                <span
                  style={{
                    color:
                      email.reply_to_domain !== email.from_domain ? 'var(--danger)' : 'inherit',
                    fontWeight: email.reply_to_domain !== email.from_domain ? 700 : 500,
                  }}
                >
                  {email.reply_to_addr}
                </span>
              </div>
            )}

            <div>
              <span style={{ color: 'var(--muted)' }}>Sent To: </span>
              <span>{email.to_addr}</span>
            </div>
          </div>

          <div
            style={{
              marginTop: 4,
              padding: '13px 15px',
              borderRadius: 10,
              background: 'var(--surface)',
              border: '1px solid var(--border)',
              fontSize: '0.88rem',
              color: 'var(--text)',
            }}
          >
            {email.body_text || 'No plain-text message body.'}
          </div>
        </div>

        {/* Links & Attachments presented cleanly */}
        {email.links.length > 0 && (
          <div style={{ marginTop: 16, display: 'grid', gap: 8 }}>
            <div style={{ fontSize: '0.8rem', fontWeight: 750, color: 'var(--muted)' }}>
              Links Inside This Email ({email.links.length})
            </div>
            {email.links.map((lnk, idx) => (
              <div key={idx} className="soft-box">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <span className={`pill ${lnk.deceptive_mismatch ? 'pill-danger' : 'pill-safe'}`}>
                    <ExternalLink size={12} />
                    {lnk.deceptive_mismatch ? 'Misleading Destination' : 'Destination Matches Text'}
                  </span>
                  <button
                    type="button"
                    className="btn"
                    style={{ padding: '4px 10px', fontSize: '0.76rem' }}
                    onClick={() =>
                      void onPin({
                        artifact_type: 'phishing_link',
                        label: `Link to ${lnk.href_host}`,
                        content_excerpt: `Shown: ${lnk.display_text} -> Actual: ${lnk.href}`,
                      })
                    }
                  >
                    <BookmarkPlus size={13} /> Save
                  </button>
                </div>
                <div style={{ fontSize: '0.83rem' }}>
                  <div style={{ color: 'var(--muted)' }}>
                    <strong>What the user sees:</strong> {lnk.display_text}
                  </div>
                  <div
                    style={{
                      color: lnk.deceptive_mismatch ? 'var(--danger)' : 'var(--safe)',
                      fontWeight: 650,
                      marginTop: 2,
                    }}
                  >
                    <strong>Where it really goes (safe text):</strong>{' '}
                    <span className="mono">{lnk.href.replace(/^https?:\/\//i, 'hxxps://')}</span>
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}

        {email.attachments.length > 0 && (
          <div style={{ marginTop: 16, display: 'grid', gap: 8 }}>
            <div style={{ fontSize: '0.8rem', fontWeight: 750, color: 'var(--muted)' }}>
              Attached Files ({email.attachments.length})
            </div>
            {email.attachments.map((att) => {
              const risky = att.risk_level === 'high_risk_executable_or_macro';
              return (
                <div key={att.sha256} className="soft-box">
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                      <Paperclip size={15} color={risky ? 'var(--danger)' : 'var(--brand)'} />
                      <strong>{att.filename}</strong>
                      <span className={`pill ${risky ? 'pill-danger' : 'pill-safe'}`}>
                        {att.double_extension
                          ? 'Disguised Double Extension'
                          : risky
                            ? 'Can Run Macros / Code'
                            : 'Standard Document'}
                      </span>
                    </div>
                    <button
                      type="button"
                      className="btn"
                      style={{ padding: '4px 10px', fontSize: '0.76rem' }}
                      onClick={() =>
                        void onPin({
                          artifact_type: 'attachment_hash',
                          label: `File: ${att.filename}`,
                          content_excerpt: `${att.filename} SHA-256: ${att.sha256}`,
                        })
                      }
                    >
                      <BookmarkPlus size={13} /> Save Hash
                    </button>
                  </div>
                  <details className="tech-disclosure">
                    <summary>Show file SHA-256 fingerprint &amp; size</summary>
                    <div className="mono" style={{ fontSize: '0.74rem', color: 'var(--muted)' }}>
                      SHA-256: {att.sha256} ({att.size_bytes} bytes · {att.content_type})
                    </div>
                  </details>
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Right: Plain-English Phishing Verdict & Findings */}
      <section className="story-card" aria-label="Email Trust & Phishing Findings">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 12 }}>
          {isClean ? (
            <ShieldCheck size={20} color="var(--safe)" />
          ) : (
            <ShieldAlert size={20} color="var(--danger)" />
          )}
          <h2 style={{ margin: 0, fontSize: '1.06rem' }}>
            {isClean ? 'Email Looks Legitimate' : 'Why This Email Looks Suspicious'}
          </h2>
        </div>

        <div style={{ display: 'flex', gap: 7, flexWrap: 'wrap', marginBottom: 14 }}>
          {authPill('SPF', email.authentication.spf)}
          {authPill('DKIM', email.authentication.dkim)}
          {authPill('DMARC', email.authentication.dmarc)}
        </div>

        {/* Originating Mail Server IP Ownership Card */}
        {externalSenderHop?.ip_profile && (
          <div
            className="soft-box"
            style={{
              marginBottom: 14,
              background:
                externalSenderHop.ip_profile.hosting_risk === 'trusted_provider'
                  ? 'var(--safe-soft)'
                  : 'var(--surface-soft)',
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
                <Building2 size={15} color="var(--brand)" />
                <strong style={{ fontSize: '0.88rem' }}>
                  Sending Server Owner: {externalSenderHop.ip_profile.owner_org}
                </strong>
              </div>
              <span
                className={`pill ${
                  externalSenderHop.ip_profile.hosting_risk === 'trusted_provider'
                    ? 'pill-safe'
                    : externalSenderHop.ip_profile.hosting_risk === 'high_risk_hosting'
                      ? 'pill-danger'
                      : 'pill-warn'
                }`}
              >
                {externalSenderHop.ip_profile.infra_type}
              </span>
            </div>
            <div className="mono" style={{ fontSize: '0.77rem', color: 'var(--muted)' }}>
              IP {externalSenderHop.ip_profile.defanged_ip} · {externalSenderHop.ip_profile.asn} (
              {externalSenderHop.ip_profile.cidr_block}) · {externalSenderHop.ip_profile.city},{' '}
              {externalSenderHop.ip_profile.country}
            </div>
            <div style={{ fontSize: '0.83rem', color: 'var(--muted)' }}>
              {externalSenderHop.ip_profile.analyst_insight}
            </div>
          </div>
        )}

        {isClean ? (
          <div className="soft-box" style={{ background: 'var(--safe-soft)' }}>
            <strong style={{ color: 'var(--safe)' }}>Verified Sender &amp; Safe Content</strong>
            <div style={{ fontSize: '0.86rem', color: 'var(--muted)' }}>
              The sender passed cryptographic DKIM and DMARC checks, links go directly to the
              expected vendor domain, and the attached PDF carries no executable macros.
            </div>
          </div>
        ) : (
          <div style={{ display: 'grid', gap: 10 }}>
            {email.phishing_signals.map((sig, i) => (
              <div
                key={`${sig.code}-${i}`}
                className="soft-box"
                style={{
                  background:
                    sig.severity === 'critical' || sig.severity === 'high'
                      ? 'var(--danger-soft)'
                      : 'var(--warn-soft)',
                  borderColor:
                    sig.severity === 'critical' || sig.severity === 'high'
                      ? 'color-mix(in srgb, var(--danger) 26%, var(--border))'
                      : 'color-mix(in srgb, var(--warn) 28%, var(--border))',
                }}
              >
                <div style={{ fontWeight: 750, fontSize: '0.9rem' }}>
                  {FRIENDLY_SIGNAL_TITLES[sig.code] ?? sig.code}
                </div>
                <div style={{ fontSize: '0.84rem', color: 'var(--muted)' }}>{sig.detail}</div>
              </div>
            ))}
          </div>
        )}

        {email.received_hops.length > 0 && (
          <details className="tech-disclosure" style={{ marginTop: 16 }}>
            <summary>
              Show mail server delivery path ({email.received_hops.length} server hops)
            </summary>
            <div style={{ display: 'grid', gap: 6 }}>
              {email.received_hops.map((h) => (
                <div key={h.hop} className="code-box" style={{ fontSize: '0.73rem' }}>
                  <strong>Hop {h.hop}:</strong> {h.from_host} → {h.by_host}{' '}
                  {h.ip ? `(${h.ip})` : ''}
                </div>
              ))}
            </div>
          </details>
        )}
      </section>
    </div>
  );
}
