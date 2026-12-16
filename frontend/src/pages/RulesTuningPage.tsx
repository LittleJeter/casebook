import { useState } from 'react';
import { Code2, Filter, ShieldCheck, Trash2 } from 'lucide-react';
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
    'Approved SaaS billing sender via SendGrid ESP during SPF transition',
  );
  const [expiresDays, setExpiresDays] = useState(30);
  const [yamlModeMap, setYamlModeMap] = useState<Record<string, 'native' | 'sigma' | null>>({});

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
      onNotify(`Created ${expiresDays}-day expiring tuning rule for ${selectedRuleId}`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Tuning rule rejected');
    }
  };

  return (
    <div style={{ padding: '18px 20px 36px', display: 'flex', flexDirection: 'column', gap: 18 }}>
      {/* Scoped False-Positive Tuning Builder */}
      <section className="forensic-pane" aria-label="Expiring False-Positive Tuning Builder">
        <div className="pane-header">
          <div>
            <div className="pane-step-badge">ALERT HYGIENE &amp; SUPPRESSION GOVERNANCE</div>
            <h2 className="pane-title">Scoped False-Positive Tuning Rules (Mandatory Expiry)</h2>
          </div>
          <span className="badge badge-teal">{tuningRules.length} ACTIVE SUPPRESSIONS</span>
        </div>

        <div className="pane-body">
          <form
            onSubmit={(e) => void handleCreateTuning(e)}
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 190px), 1fr))',
              gap: 10,
              alignItems: 'end',
            }}
          >
            <label style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
              <span className="kpi-lbl">Target Rule</span>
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

            <label style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
              <span className="kpi-lbl">Scope Field</span>
              <select
                className="select"
                value={scopeField}
                onChange={(e) => setScopeField(e.target.value)}
              >
                <option value="sender_domain">sender_domain</option>
                <option value="process_path">process_path</option>
                <option value="command_line">command_line</option>
                <option value="query_domain">query_domain</option>
              </select>
            </label>

            <label style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
              <span className="kpi-lbl">Scoped Value (Wildcards Blocked)</span>
              <input
                className="input"
                value={scopeValue}
                onChange={(e) => setScopeValue(e.target.value)}
                required
              />
            </label>

            <label style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
              <span className="kpi-lbl">Expiry Window (1–90 Days)</span>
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

            <label style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
              <span className="kpi-lbl">Audit Justification</span>
              <input
                className="input"
                value={justification}
                onChange={(e) => setJustification(e.target.value)}
                required
              />
            </label>

            <button type="submit" className="btn btn-cobalt" style={{ height: 34 }}>
              <Filter size={13} /> Add Expiring Suppression
            </button>
          </form>

          {tuningRules.length > 0 && (
            <div style={{ display: 'grid', gap: 6, marginTop: 6 }}>
              {tuningRules.map((tr) => (
                <div
                  key={tr.id}
                  className="sub-card"
                  style={{
                    flexDirection: 'row',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    flexWrap: 'wrap',
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                    <span className="badge badge-cobalt mono">{tr.rule_id}</span>
                    <code className="mono" style={{ fontSize: '0.75rem' }}>
                      {tr.scope_field} contains &quot;{tr.scope_value}&quot;
                    </code>
                    <span style={{ fontSize: '0.76rem', color: 'var(--muted)' }}>
                      — {tr.justification} (Expires {tr.expires_at.slice(0, 10)})
                    </span>
                  </div>
                  <button
                    type="button"
                    className="btn"
                    style={{ padding: '3px 8px', fontSize: '0.71rem' }}
                    onClick={async () => {
                      const wb = await api.deleteTuningRule(tr.id);
                      onUpdated(wb);
                      await onRefreshRules();
                      onNotify('Removed tuning suppression');
                    }}
                  >
                    <Trash2 size={12} /> Remove
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      </section>

      {/* 10 Detection-as-Code YAML Rules Catalog */}
      <section className="forensic-pane" aria-label="SOC Detection-as-Code Catalog">
        <div className="pane-header">
          <div>
            <div className="pane-step-badge">DETECTION-AS-CODE &amp; SIGMA TRANSPILER</div>
            <h2 className="pane-title">10 MITRE ATT&amp;CK Phishing, EDR &amp; C2 Rules</h2>
          </div>
          <span className="badge badge-violet">
            <ShieldCheck size={11} /> 23 CI FIXTURES VERIFIED
          </span>
        </div>

        <div className="pane-body" style={{ gap: 10 }}>
          {rules.map((r) => {
            const mode = yamlModeMap[r.id] ?? null;
            return (
              <div key={r.id} className="sub-card">
                <div
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'flex-start',
                    gap: 10,
                    flexWrap: 'wrap',
                  }}
                >
                  <div style={{ minWidth: 0 }}>
                    <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: 4 }}>
                      <span className="badge mono">{r.id}</span>
                      <span
                        className={`badge ${r.severity === 'critical' ? 'badge-rose' : 'badge-amber'}`}
                      >
                        {r.severity}
                      </span>
                      <span className="badge badge-cobalt mono">{r.log_source}</span>
                      <span className="badge badge-violet mono">
                        {r.mitre_attack.technique_id} · {r.mitre_attack.tactic}
                      </span>
                      {r.triggered_cases > 0 && (
                        <span className="badge badge-rose">
                          MATCHED IN {r.triggered_cases} CASE(S)
                        </span>
                      )}
                    </div>
                    <strong style={{ fontSize: '0.88rem' }}>{r.name}</strong>
                    <div style={{ fontSize: '0.78rem', color: 'var(--muted)', marginTop: 2 }}>
                      {r.description}
                    </div>
                  </div>

                  <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                    <button
                      type="button"
                      className="btn"
                      style={{ padding: '4px 8px', fontSize: '0.72rem' }}
                      onClick={() =>
                        setYamlModeMap((m) => ({
                          ...m,
                          [r.id]: mode === 'native' ? null : 'native',
                        }))
                      }
                    >
                      <Code2 size={12} /> Rule YAML
                    </button>
                    <button
                      type="button"
                      className="btn"
                      style={{ padding: '4px 8px', fontSize: '0.72rem' }}
                      onClick={() =>
                        setYamlModeMap((m) => ({
                          ...m,
                          [r.id]: mode === 'sigma' ? null : 'sigma',
                        }))
                      }
                    >
                      <Code2 size={12} /> Sigma Export
                    </button>
                    <button
                      type="button"
                      className={`btn ${r.enabled ? 'btn-active-nav' : ''}`}
                      style={{ padding: '4px 9px', fontSize: '0.72rem' }}
                      onClick={async () => {
                        const res = await api.toggleRule(r.id, !r.enabled);
                        onUpdated(res.workbench);
                        await onRefreshRules();
                        onNotify(`${r.id} ${res.enabled ? 'enabled' : 'disabled'}`);
                      }}
                    >
                      {r.enabled ? 'Enabled' : 'Disabled'}
                    </button>
                  </div>
                </div>

                {mode && (
                  <pre className="code-box" style={{ maxHeight: 210 }}>
                    {mode === 'sigma' ? r.sigma_yaml : r.raw_yaml}
                  </pre>
                )}
              </div>
            );
          })}
        </div>
      </section>
    </div>
  );
}
