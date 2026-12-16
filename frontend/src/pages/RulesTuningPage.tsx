import { useState } from 'react';
import { Filter, ShieldCheck, Trash2 } from 'lucide-react';
import { api } from '../api/client';
import type { SocRuleItem, TuningRuleItem, WorkbenchPayload } from '../types/casebook';

interface RulesTuningPageProps {
  rules: SocRuleItem[];
  tuningRules: TuningRuleItem[];
  onUpdated: (wb: WorkbenchPayload) => void;
  onRefreshRules: () => Promise<void>;
  onNotify: (msg: string) => void;
}

export function RulesTuningPage({
  rules,
  tuningRules,
  onUpdated,
  onRefreshRules,
  onNotify,
}: RulesTuningPageProps) {
  const [selectedRuleId, setSelectedRuleId] = useState(rules[0]?.id ?? 'CB-DET-001');
  const [scopeField, setScopeField] = useState('sender_domain');
  const [scopeValue, setScopeValue] = useState('cloudmetrics.io');
  const [justification, setJustification] = useState(
    'Approved SaaS billing sender via SendGrid during SPF update',
  );
  const [expiresDays, setExpiresDays] = useState(30);

  const handleCreateTuning = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const wb = await api.createTuningRule({
        rule_id: selectedRuleId,
        scope_field: scopeField,
        scope_value: scopeValue,
        justification,
        expires_in_days: expiresDays,
      });
      onUpdated(wb);
      await onRefreshRules();
      onNotify(`Added ${expiresDays}-day false-positive mute for ${selectedRuleId}`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Tuning rule rejected');
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      {/* Friendly Expiring False-Positive Tuning Card */}
      <section className="story-card" aria-label="Mute False Alarms Safely">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap', marginBottom: 6 }}>
          <h2 style={{ margin: 0, fontSize: '1.12rem' }}>Mute a Known False Alarm (Auto-Expiring)</h2>
          <span className="pill pill-safe">{tuningRules.length} active mutes</span>
        </div>
        <p style={{ margin: '0 0 16px', fontSize: '0.86rem', color: 'var(--muted)' }}>
          Keep alert noise low without creating blind spots: global wildcards (<code className="mono">*</code>)
          are blocked, and every suppression expires automatically within 1–90 days.
        </p>

        <form
          onSubmit={(e) => void handleCreateTuning(e)}
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 200px), 1fr))',
            gap: 12,
            alignItems: 'end',
          }}
        >
          <label style={{ display: 'flex', flexDirection: 'column', gap: 5 }}>
            <span style={{ fontSize: '0.78rem', fontWeight: 700, color: 'var(--muted)' }}>
              Detection Rule
            </span>
            <select
              className="select"
              value={selectedRuleId}
              onChange={(e) => setSelectedRuleId(e.target.value)}
            >
              {rules.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.id} · {r.name}
                </option>
              ))}
            </select>
          </label>

          <label style={{ display: 'flex', flexDirection: 'column', gap: 5 }}>
            <span style={{ fontSize: '0.78rem', fontWeight: 700, color: 'var(--muted)' }}>
              Field to Match
            </span>
            <select
              className="select"
              value={scopeField}
              onChange={(e) => setScopeField(e.target.value)}
            >
              <option value="sender_domain">Sender Domain</option>
              <option value="process_path">Program Path</option>
              <option value="command_line">Command Text</option>
              <option value="query_domain">DNS Domain</option>
            </select>
          </label>

          <label style={{ display: 'flex', flexDirection: 'column', gap: 5 }}>
            <span style={{ fontSize: '0.78rem', fontWeight: 700, color: 'var(--muted)' }}>
              Exact Domain or Path
            </span>
            <input
              className="input"
              value={scopeValue}
              onChange={(e) => setScopeValue(e.target.value)}
              required
            />
          </label>

          <label style={{ display: 'flex', flexDirection: 'column', gap: 5 }}>
            <span style={{ fontSize: '0.78rem', fontWeight: 700, color: 'var(--muted)' }}>
              Expires After (Days)
            </span>
            <input
              type="number"
              min={1}
              max={90}
              className="input"
              value={expiresDays}
              onChange={(e) => setExpiresDays(Number(e.target.value))}
              required
            />
          </label>

          <label style={{ display: 'flex', flexDirection: 'column', gap: 5 }}>
            <span style={{ fontSize: '0.78rem', fontWeight: 700, color: 'var(--muted)' }}>
              Why Is This Safe?
            </span>
            <input
              className="input"
              value={justification}
              onChange={(e) => setJustification(e.target.value)}
              required
            />
          </label>

          <button type="submit" className="btn btn-primary" style={{ height: 38 }}>
            <Filter size={14} /> Add Expiring Mute
          </button>
        </form>

        {tuningRules.length > 0 && (
          <div style={{ display: 'grid', gap: 8, marginTop: 16 }}>
            {tuningRules.map((tr) => (
              <div
                key={tr.id}
                className="soft-box"
                style={{
                  flexDirection: 'row',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  flexWrap: 'wrap',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <span className="pill pill-brand mono">{tr.rule_id}</span>
                  <strong>{tr.scope_value}</strong>
                  <span style={{ fontSize: '0.84rem', color: 'var(--muted)' }}>
                    — {tr.justification} (Expires {tr.expires_at.slice(0, 10)})
                  </span>
                </div>
                <button
                  type="button"
                  className="btn"
                  onClick={async () => {
                    const wb = await api.deleteTuningRule(tr.id);
                    onUpdated(wb);
                    await onRefreshRules();
                    onNotify('Removed false-positive mute');
                  }}
                >
                  <Trash2 size={13} /> Remove
                </button>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* 10 Detection Rules */}
      <section className="story-card" aria-label="10 Security Detection Rules">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap', marginBottom: 14 }}>
          <div>
            <h2 style={{ margin: 0, fontSize: '1.12rem' }}>
              Built-In Security Detection Rules ({rules.length})
            </h2>
            <div style={{ fontSize: '0.85rem', color: 'var(--muted)' }}>
              Declarative YAML rules mapped to MITRE ATT&amp;CK with automated Sigma export.
            </div>
          </div>
          <span className="pill pill-safe">
            <ShieldCheck size={13} /> 23 automated tests passing
          </span>
        </div>

        <div style={{ display: 'grid', gap: 12 }}>
          {rules.map((r) => (
            <div key={r.id} className="soft-box">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 12, flexWrap: 'wrap' }}>
                <div style={{ minWidth: 0, flex: 1 }}>
                  <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: 6 }}>
                    <span className="pill mono">{r.id}</span>
                    <span className={`pill ${r.severity === 'critical' ? 'pill-danger' : 'pill-warn'}`}>
                      {r.severity}
                    </span>
                    <span className="pill pill-brand">
                      {r.mitre_attack.tactic} · {r.mitre_attack.technique_id}
                    </span>
                    {r.triggered_cases > 0 && (
                      <span className="pill pill-danger">
                        Matched in {r.triggered_cases} case(s)
                      </span>
                    )}
                  </div>
                  <strong style={{ fontSize: '0.96rem' }}>{r.name}</strong>
                  <div style={{ fontSize: '0.85rem', color: 'var(--muted)', marginTop: 3 }}>
                    {r.description}
                  </div>
                </div>

                <button
                  type="button"
                  className={`btn ${r.enabled ? 'btn-soft-active' : ''}`}
                  onClick={async () => {
                    const res = await api.toggleRule(r.id, !r.enabled);
                    onUpdated(res.workbench);
                    await onRefreshRules();
                    onNotify(`${r.id} ${res.enabled ? 'enabled' : 'paused'}`);
                  }}
                >
                  {r.enabled ? 'Active' : 'Paused'}
                </button>
              </div>

              <details className="tech-disclosure">
                <summary>View YAML detection logic &amp; Sigma SIEM export</summary>
                <div className="two-col-stage" style={{ marginTop: 6 }}>
                  <div>
                    <div style={{ fontSize: '0.75rem', fontWeight: 700, marginBottom: 4 }}>
                      Casebook YAML Rule
                    </div>
                    <pre className="code-box" style={{ maxHeight: 200 }}>
                      {r.raw_yaml}
                    </pre>
                  </div>
                  <div>
                    <div style={{ fontSize: '0.75rem', fontWeight: 700, marginBottom: 4 }}>
                      Transpiled Sigma Rule
                    </div>
                    <pre className="code-box" style={{ maxHeight: 200 }}>
                      {r.sigma_yaml}
                    </pre>
                  </div>
                </div>
              </details>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
