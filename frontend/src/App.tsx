import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Copy,
  Download,
  FilePlus2,
  FileText,
  FolderOpen,
  Moon,
  RotateCcw,
  Search,
  Sliders,
  Sun,
  X,
} from 'lucide-react';
import { api } from './api/client';
import { EmailDissectorPane } from './components/EmailDissectorPane';
import { EvidenceLockerRail } from './components/EvidenceLockerRail';
import { ProcessLineagePane } from './components/ProcessLineagePane';
import { RulesTuningPage } from './pages/RulesTuningPage';
import type {
  CaseExportPackage,
  CustodyVerification,
  SocRuleItem,
  WorkbenchPayload,
} from './types/casebook';
import { handleDialogBackdropClick } from './utils/dialog';

type ViewMode = 'desk' | 'rules';
type Scheme = 'light' | 'dark';

function readScheme(): Scheme {
  try {
    return localStorage.getItem('casebook-scheme') === 'dark' ? 'dark' : 'light';
  } catch {
    return 'light';
  }
}

function applyScheme(next: Scheme) {
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (meta) meta.setAttribute('content', next);
  try {
    localStorage.setItem('casebook-scheme', next);
  } catch {
    // ignore
  }
}

export function App() {
  const [view, setView] = useState<ViewMode>('desk');
  const [scheme, setScheme] = useState<Scheme>(() => readScheme());
  const [workbench, setWorkbench] = useState<WorkbenchPayload | null>(null);
  const [rules, setRules] = useState<SocRuleItem[]>([]);
  const [notesDraft, setNotesDraft] = useState('');
  const [toast, setToast] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Modals
  const [exportOpen, setExportOpen] = useState(false);
  const [exportMode, setExportMode] = useState<'postmortem' | 'stix'>('postmortem');
  const [exportPkg, setExportPkg] = useState<CaseExportPackage | null>(null);
  const exportRef = useRef<HTMLDialogElement>(null);

  const [custodyOpen, setCustodyOpen] = useState(false);
  const [custodyData, setCustodyData] = useState<CustodyVerification | null>(null);
  const custodyRef = useRef<HTMLDialogElement>(null);

  const [ingestOpen, setIngestOpen] = useState(false);
  const [ingestTitle, setIngestTitle] = useState('Reported Suspicious Payroll Lure');
  const [ingestHost, setIngestHost] = useState('WKSTN-HR-021');
  const [ingestUser, setIngestUser] = useState('ACME\\jordan.lee');
  const [ingestEml, setIngestEml] = useState(
    'From: "ACME HR" <hr-portal@acrne-corp.com>\nReply-To: collect@hr-drop-box.net\nTo: jordan.lee@acme.io\nSubject: Urgent Direct Deposit Verification\nAuthentication-Results: mx.acme.io; spf=fail; dkim=fail; dmarc=fail\nContent-Type: text/html\n\n<html><body>Verify at <a href="https://cdn-telemetry-edge.net/hr">https://hr.acme.io</a></body></html>',
  );
  const [ingestEdr, setIngestEdr] = useState('');
  const ingestRef = useRef<HTMLDialogElement>(null);

  const [paletteOpen, setPaletteOpen] = useState(false);
  const [paletteQuery, setPaletteQuery] = useState('');
  const paletteRef = useRef<HTMLDialogElement>(null);

  const notify = useCallback((msg: string) => setToast(msg), []);

  useEffect(() => {
    applyScheme(scheme);
  }, [scheme]);

  useEffect(() => {
    if (!toast) return;
    const t = setTimeout(() => setToast(null), 3500);
    return () => clearTimeout(t);
  }, [toast]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  useEffect(() => {
    const sync = (dlg: HTMLDialogElement | null, open: boolean) => {
      if (!dlg) return;
      if (open && !dlg.open) dlg.showModal();
      else if (!open && dlg.open) dlg.close();
    };
    sync(exportRef.current, exportOpen);
    sync(custodyRef.current, custodyOpen);
    sync(ingestRef.current, ingestOpen);
    sync(paletteRef.current, paletteOpen);
  }, [exportOpen, custodyOpen, ingestOpen, paletteOpen]);

  const refreshRules = useCallback(async () => {
    const rs = await api.getRules();
    setRules(rs);
  }, []);

  const refreshAll = useCallback(async () => {
    try {
      setError(null);
      const [wb, rs] = await Promise.all([api.getWorkbench(), api.getRules()]);
      setWorkbench(wb);
      setNotesDraft(wb.active_dossier.case.analyst_notes);
      setRules(rs);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to reach Casebook API');
    }
  }, []);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  const dossier = workbench?.active_dossier;

  const handleOpenExport = async () => {
    if (!dossier) return;
    const pkg = await api.exportCase(dossier.case.slug);
    setExportPkg(pkg);
    setExportOpen(true);
  };

  const handleVerifyCustody = async () => {
    if (!dossier) return;
    const res = await api.verifyCustody(dossier.case.slug);
    setCustodyData(res);
    setCustodyOpen(true);
    notify(
      res.valid
        ? `SHA-256 Chain of Custody verified (${res.entry_count} blocks intact)`
        : `Tamper alert at block #${res.broken_at_seq}`,
    );
  };

  const paletteItems = [
    ...(workbench?.cases ?? []).map((c) => ({
      id: `case-${c.slug}`,
      group: 'Case',
      label: `${c.case_number} · ${c.title}`,
      run: async () => {
        const wb = await api.activateCase(c.slug);
        setWorkbench(wb);
        setNotesDraft(wb.active_dossier.case.analyst_notes);
        setView('desk');
      },
    })),
    {
      id: 'act-ingest',
      group: 'Ingest',
      label: 'Import Raw .eml Phishing Lure or Sysmon JSON Telemetry',
      run: () => setIngestOpen(true),
    },
    {
      id: 'act-export',
      group: 'Export',
      label: 'Export DFIR Post-Mortem (.md) & STIX 2.1 Indicator Bundle (.json)',
      run: () => void handleOpenExport(),
    },
    {
      id: 'act-custody',
      group: 'Custody',
      label: 'Verify SHA-256 Chain-of-Custody Evidence Locker',
      run: () => void handleVerifyCustody(),
    },
    {
      id: 'nav-rules',
      group: 'Rules',
      label: 'Open 10 SOC YAML Detection Rules & Expiring False-Positive Tuning',
      run: () => setView('rules'),
    },
  ].filter((i) => !paletteQuery || i.label.toLowerCase().includes(paletteQuery.toLowerCase()));

  return (
    <>
      {/* Top Safari / Xcode Document Case-Tab Strip */}
      <header className="lab-top-chrome">
        <div className="lab-brand">
          <span className="lab-brand-mark" />
          <span>CASEBOOK</span>
          <span className="mono" style={{ fontSize: '0.68rem', color: 'var(--muted)' }}>
            DFIR
          </span>
        </div>

        <nav className="case-tab-strip" aria-label="Open Investigation Cases">
          {(workbench?.cases ?? []).map((c) => (
            <button
              key={c.slug}
              type="button"
              className="case-doc-tab"
              aria-current={c.is_active && view === 'desk' ? 'true' : undefined}
              onClick={async (e) => {
                e.currentTarget.scrollIntoView({ block: 'nearest', inline: 'nearest' });
                const wb = await api.activateCase(c.slug);
                setWorkbench(wb);
                setNotesDraft(wb.active_dossier.case.analyst_notes);
                setView('desk');
              }}
            >
              <span
                style={{
                  width: 7,
                  height: 7,
                  borderRadius: '50%',
                  flexShrink: 0,
                  background:
                    c.severity === 'critical'
                      ? 'var(--rose)'
                      : c.severity === 'high'
                        ? 'var(--amber)'
                        : 'var(--teal)',
                }}
              />
              <span className="mono" style={{ fontWeight: 760, flexShrink: 0 }}>
                {c.case_number.replace('CASE-2026-', 'C-')}
              </span>
              <span className="case-tab-title">{c.title}</span>
            </button>
          ))}
        </nav>

        <div className="lab-actions-bar">
          <button
            type="button"
            className={`btn ${view === 'desk' ? 'btn-active-nav' : ''}`}
            onClick={() => setView('desk')}
          >
            <FolderOpen size={13} /> Forensic Desk
          </button>
          <button
            type="button"
            className={`btn ${view === 'rules' ? 'btn-active-nav' : ''}`}
            onClick={() => setView('rules')}
          >
            <Sliders size={13} /> Rules &amp; Tuning
          </button>
          <button type="button" className="btn btn-cobalt" onClick={() => setIngestOpen(true)}>
            <FilePlus2 size={13} /> Ingest .eml / EDR
          </button>
          <button type="button" className="btn" onClick={() => void handleOpenExport()}>
            <FileText size={13} /> Post-Mortem / STIX
          </button>
          <button
            type="button"
            className="btn"
            aria-label="Open Quick Jump Palette"
            onClick={() => {
              setPaletteQuery('');
              setPaletteOpen(true);
            }}
          >
            <Search size={13} /> <span className="mono">⌘K</span>
          </button>
          <button
            type="button"
            className="btn"
            aria-label="Toggle lab color scheme"
            onClick={() => setScheme((s) => (s === 'light' ? 'dark' : 'light'))}
          >
            {scheme === 'dark' ? <Sun size={13} /> : <Moon size={13} />}
          </button>
        </div>
      </header>

      {error && (
        <div style={{ padding: '12px 20px', color: 'var(--rose)', fontWeight: 700 }}>
          API Error: {error}
        </div>
      )}

      {view === 'rules' && workbench && (
        <RulesTuningPage
          rules={rules}
          tuningRules={workbench.tuning_rules}
          onUpdated={(wb) => setWorkbench(wb)}
          onRefreshRules={refreshRules}
          onNotify={notify}
        />
      )}

      {view === 'desk' && dossier && (
        <main>
          {/* Case Dossier Header Ribbon */}
          <section className="dossier-ribbon" aria-label="Active Case Summary & Disposition">
            <div className="dossier-title-row">
              <div style={{ minWidth: 0, flex: 1 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 7, flexWrap: 'wrap', marginBottom: 4 }}>
                  <span className="badge badge-cobalt mono">{dossier.case.case_number}</span>
                  <span
                    className={`badge ${
                      dossier.case.severity === 'critical'
                        ? 'badge-rose'
                        : dossier.case.severity === 'high'
                          ? 'badge-amber'
                          : 'badge-teal'
                    }`}
                  >
                    {dossier.case.severity} SEVERITY
                  </span>
                  <span className="badge mono">
                    HOST: {dossier.case.host_name} ({dossier.case.host_ip})
                  </span>
                  <span className="badge mono">USER: {dossier.case.affected_user}</span>
                </div>
                <h1 style={{ margin: 0, fontSize: '1.18rem', fontWeight: 800 }}>
                  {dossier.case.title}
                </h1>
                <div style={{ fontSize: '0.81rem', color: 'var(--muted)', marginTop: 3 }}>
                  {dossier.case.summary}
                </div>
              </div>

              {/* Analyst Disposition & Case Lifecycle Controls */}
              <div
                style={{
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 6,
                  minWidth: 'min(100%, 340px)',
                }}
              >
                <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
                  <select
                    aria-label="Analyst disposition"
                    className="select"
                    value={dossier.case.disposition}
                    onChange={async (e) => {
                      try {
                        const wb = await api.updateDisposition(dossier.case.slug, {
                          disposition: e.target.value,
                        });
                        setWorkbench(wb);
                        notify(`Disposition updated: ${e.target.value}`);
                      } catch (err) {
                        notify(err instanceof Error ? err.message : 'Update rejected');
                      }
                    }}
                  >
                    <option value="undetermined">Disposition: Undetermined</option>
                    <option value="true_positive_contained">True Positive — Contained</option>
                    <option value="true_positive_escalated">True Positive — Escalated</option>
                    <option value="benign_true_positive">Benign True Positive</option>
                    <option value="false_positive_tuned">False Positive — Tuned</option>
                  </select>

                  <select
                    aria-label="Case status"
                    className="select"
                    value={dossier.case.status}
                    onChange={async (e) => {
                      try {
                        const wb = await api.updateDisposition(dossier.case.slug, {
                          status: e.target.value,
                        });
                        setWorkbench(wb);
                        notify(`Case status: ${e.target.value.toUpperCase()}`);
                      } catch (err) {
                        notify(err instanceof Error ? err.message : 'Status transition blocked');
                      }
                    }}
                  >
                    <option value="open">Status: OPEN</option>
                    <option value="investigating">Status: INVESTIGATING</option>
                    <option value="contained">Status: CONTAINED</option>
                    <option value="closed">Status: CLOSED</option>
                  </select>

                  <button
                    type="button"
                    className="btn"
                    title="Reset seeded case"
                    onClick={async () => {
                      try {
                        const wb = await api.resetCase(dossier.case.slug);
                        setWorkbench(wb);
                        setNotesDraft('');
                        notify(`Reset ${dossier.case.case_number} to initial evidence state`);
                      } catch (err) {
                        notify(err instanceof Error ? err.message : 'Reset unavailable');
                      }
                    }}
                  >
                    <RotateCcw size={13} /> Reset
                  </button>
                </div>

                <div style={{ display: 'flex', gap: 6 }}>
                  <input
                    className="input"
                    style={{ flex: 1 }}
                    placeholder="Record analyst DFIR triage & root-cause note…"
                    aria-label="Analyst DFIR triage notes"
                    value={notesDraft}
                    onChange={(e) => setNotesDraft(e.target.value)}
                  />
                  <button
                    type="button"
                    className="btn"
                    disabled={notesDraft === dossier.case.analyst_notes}
                    onClick={async () => {
                      const wb = await api.updateDisposition(dossier.case.slug, {
                        analyst_notes: notesDraft,
                      });
                      setWorkbench(wb);
                      notify('Saved analyst note to case dossier');
                    }}
                  >
                    Save
                  </button>
                </div>
              </div>
            </div>

            {/* Forensic Metric Strip */}
            <div className="dossier-kpi-grid">
              <div className="kpi-tile">
                <div
                  className="kpi-num tabular"
                  style={{
                    color: dossier.kpis.active_detections > 0 ? 'var(--rose)' : 'var(--teal)',
                  }}
                >
                  {dossier.kpis.active_detections}
                </div>
                <div className="kpi-lbl">Active Rule Hits</div>
              </div>
              <div className="kpi-tile">
                <div
                  className="kpi-num tabular"
                  style={{
                    color: dossier.kpis.malicious_iocs > 0 ? 'var(--rose)' : 'var(--teal)',
                  }}
                >
                  {dossier.kpis.malicious_iocs} / {dossier.kpis.total_iocs}
                </div>
                <div className="kpi-lbl">Malicious IOCs</div>
              </div>
              <div className="kpi-tile">
                <div className="kpi-num tabular" style={{ color: 'var(--violet)' }}>
                  {dossier.kpis.obfuscated_scripts}
                </div>
                <div className="kpi-lbl">Decoded Scripts</div>
              </div>
              <div className="kpi-tile">
                <div
                  className="kpi-num tabular"
                  style={{
                    color:
                      dossier.kpis.periodic_beacons + dossier.kpis.high_entropy_dns > 0
                        ? 'var(--rose)'
                        : undefined,
                  }}
                >
                  {dossier.kpis.periodic_beacons + dossier.kpis.high_entropy_dns}
                </div>
                <div className="kpi-lbl">C2 Beacons / DNS Exfil</div>
              </div>
              <div className="kpi-tile">
                <div className="kpi-num tabular" style={{ color: 'var(--cobalt)' }}>
                  {dossier.kpis.pinned_evidence}
                </div>
                <div className="kpi-lbl">SHA-256 Custody Blocks</div>
              </div>
              <div className="kpi-tile">
                <div className="kpi-num tabular" style={{ color: 'var(--teal)' }}>
                  {dossier.kpis.containment_actions}
                </div>
                <div className="kpi-lbl">Containment Logged</div>
              </div>
            </div>
          </section>

          {/* 3-Pane Forensic Triptych Desk */}
          <div className="triptych-desk">
            <EmailDissectorPane
              email={dossier.email}
              onPin={async (payload) => {
                const wb = await api.pinEvidence(dossier.case.slug, payload);
                setWorkbench(wb);
                notify(`Sealed '${payload.label}' into SHA-256 Evidence Locker`);
              }}
            />

            <ProcessLineagePane
              processes={dossier.edr.flattened_processes}
              detections={dossier.detections}
              onPin={async (payload) => {
                const wb = await api.pinEvidence(dossier.case.slug, payload);
                setWorkbench(wb);
                notify(`Sealed '${payload.label}' into SHA-256 Evidence Locker`);
              }}
            />

            <EvidenceLockerRail
              dossier={dossier}
              onNotify={notify}
              onVerifyCustody={handleVerifyCustody}
              onPin={async (payload) => {
                const wb = await api.pinEvidence(dossier.case.slug, payload);
                setWorkbench(wb);
                notify(`Sealed '${payload.label}' into SHA-256 Evidence Locker`);
              }}
              onContain={async (actionType, target) => {
                const wb = await api.containCase(dossier.case.slug, actionType, target);
                setWorkbench(wb);
                notify(`Executed ${actionType} on ${target} (case kept open for disposition)`);
              }}
            />
          </div>
        </main>
      )}

      {/* DFIR Post-Mortem Markdown & STIX 2.1 JSON Export Modal */}
      <dialog
        ref={exportRef}
        className="cb-dialog cb-dialog-wide"
        aria-label="Export DFIR Post-Mortem and STIX 2.1 Bundle"
        onClose={() => setExportOpen(false)}
        onClick={handleDialogBackdropClick}
        {...({ closedby: 'any' } as Record<string, string>)}
      >
        <div className="pane-header">
          <div>
            <strong>DFIR Incident Post-Mortem &amp; STIX 2.1 Threat-Intel Bundle</strong>
            <div style={{ fontSize: '0.74rem', color: 'var(--muted)' }}>
              All external URLs, IPs, domains, and emails are RFC-defanged for safe sharing
            </div>
          </div>
          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
            <button
              type="button"
              className={`btn ${exportMode === 'postmortem' ? 'btn-active-nav' : ''}`}
              onClick={() => setExportMode('postmortem')}
            >
              Post-Mortem (.md)
            </button>
            <button
              type="button"
              className={`btn ${exportMode === 'stix' ? 'btn-active-nav' : ''}`}
              onClick={() => setExportMode('stix')}
            >
              STIX 2.1 Bundle (.json)
            </button>
            <button
              type="button"
              className="btn"
              onClick={() => {
                if (!exportPkg) return;
                const txt =
                  exportMode === 'postmortem'
                    ? exportPkg.postmortem_markdown
                    : JSON.stringify(exportPkg.stix_bundle, null, 2);
                void navigator.clipboard.writeText(txt);
                notify(`Copied ${exportMode === 'postmortem' ? 'Post-Mortem Markdown' : 'STIX 2.1 JSON'}`);
              }}
            >
              <Copy size={12} /> Copy
            </button>
            <button
              type="button"
              className="btn btn-cobalt"
              onClick={() => {
                if (!exportPkg) return;
                const isMd = exportMode === 'postmortem';
                const txt = isMd
                  ? exportPkg.postmortem_markdown
                  : JSON.stringify(exportPkg.stix_bundle, null, 2);
                const blob = new Blob([txt], {
                  type: isMd ? 'text/markdown;charset=utf-8' : 'application/json;charset=utf-8',
                });
                const url = URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = `${exportPkg.filename_base}.${isMd ? 'md' : 'stix21.json'}`;
                a.click();
                URL.revokeObjectURL(url);
                notify(`Downloaded ${a.download}`);
              }}
            >
              <Download size={12} /> Download
            </button>
            <button
              type="button"
              className="btn"
              aria-label="Close export modal"
              onClick={() => setExportOpen(false)}
            >
              <X size={13} />
            </button>
          </div>
        </div>
        <div style={{ padding: 14 }}>
          <pre className="code-box" style={{ maxHeight: '62dvh' }}>
            {exportPkg
              ? exportMode === 'postmortem'
                ? exportPkg.postmortem_markdown
                : JSON.stringify(exportPkg.stix_bundle, null, 2)
              : 'Building package…'}
          </pre>
        </div>
      </dialog>

      {/* SHA-256 Chain-of-Custody Verification Modal */}
      <dialog
        ref={custodyRef}
        className="cb-dialog cb-dialog-wide"
        aria-label="SHA-256 Chain-of-Custody Verification"
        onClose={() => setCustodyOpen(false)}
        onClick={handleDialogBackdropClick}
        {...({ closedby: 'any' } as Record<string, string>)}
      >
        <div className="pane-header">
          <div>
            <strong>SHA-256 Chain-of-Custody Evidence Verification</strong>
            <div className="mono" style={{ fontSize: '0.71rem', color: 'var(--muted)' }}>
              SHA256(seq | prev_chain_hash | case_slug | artifact_type | sha256_digest | pinned_by |
              pinned_at | note)
            </div>
          </div>
          <button
            type="button"
            className="btn"
            aria-label="Close custody modal"
            onClick={() => setCustodyOpen(false)}
          >
            <X size={13} />
          </button>
        </div>
        <div style={{ padding: 14, maxHeight: '64dvh', overflowY: 'auto', display: 'grid', gap: 8 }}>
          {custodyData && (
            <div className="sub-card">
              <span className={`badge ${custodyData.valid ? 'badge-teal' : 'badge-rose'}`}>
                {custodyData.valid
                  ? `VERIFIED INTACT · ${custodyData.entry_count} LINKED BLOCKS`
                  : `TAMPER DETECTED AT BLOCK #${custodyData.broken_at_seq}: ${custodyData.failure_reason}`}
              </span>
            </div>
          )}
          {(custodyData?.blocks ?? []).map((b) => (
            <div key={b.seq} className="sub-card mono" style={{ fontSize: '0.71rem' }}>
              <div>
                <strong>BLOCK #{b.seq}:</strong> {b.label} ({b.artifact_type}) · {b.pinned_by}
              </div>
              <div style={{ color: 'var(--muted)' }}>ARTIFACT SHA-256: {b.sha256_digest}</div>
              <div style={{ color: 'var(--muted)' }}>PREV CHAIN HASH: {b.prev_chain_hash}</div>
              <div style={{ color: 'var(--teal)', fontWeight: 700 }}>
                CHAIN HASH: {b.chain_hash}
              </div>
            </div>
          ))}
        </div>
      </dialog>

      {/* Ingest Custom .eml / Sysmon JSON Modal */}
      <dialog
        ref={ingestRef}
        className="cb-dialog cb-dialog-wide"
        aria-label="Ingest Raw .eml or Sysmon JSON Telemetry"
        onClose={() => setIngestOpen(false)}
        onClick={handleDialogBackdropClick}
        {...({ closedby: 'any' } as Record<string, string>)}
      >
        <div className="pane-header">
          <strong>Ingest Raw RFC 5322 .eml &amp; Sysmon / EDR Telemetry</strong>
          <button
            type="button"
            className="btn"
            aria-label="Close ingest modal"
            onClick={() => setIngestOpen(false)}
          >
            <X size={13} />
          </button>
        </div>
        <form
          style={{ padding: 14, display: 'flex', flexDirection: 'column', gap: 10 }}
          onSubmit={async (e) => {
            e.preventDefault();
            try {
              const wb = await api.ingestCustomCase({
                title: ingestTitle,
                host_name: ingestHost,
                affected_user: ingestUser,
                raw_eml: ingestEml,
                edr_payload: ingestEdr || undefined,
              });
              setWorkbench(wb);
              setNotesDraft('');
              setView('desk');
              setIngestOpen(false);
              await refreshRules();
              notify(`Opened new case ${wb.active_dossier.case.case_number}`);
            } catch (err) {
              notify(err instanceof Error ? err.message : 'Ingestion failed');
            }
          }}
        >
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 190px), 1fr))',
              gap: 8,
            }}
          >
            <input
              className="input"
              value={ingestTitle}
              onChange={(e) => setIngestTitle(e.target.value)}
              placeholder="Case title"
              required
            />
            <input
              className="input"
              value={ingestHost}
              onChange={(e) => setIngestHost(e.target.value)}
              placeholder="Endpoint hostname"
              required
            />
            <input
              className="input"
              value={ingestUser}
              onChange={(e) => setIngestUser(e.target.value)}
              placeholder="Affected user"
              required
            />
          </div>
          <label style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
            <span className="kpi-lbl">Raw RFC 5322 .eml Message</span>
            <textarea
              className="textarea mono"
              rows={7}
              value={ingestEml}
              onChange={(e) => setIngestEml(e.target.value)}
            />
          </label>
          <label style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
            <span className="kpi-lbl">Optional Sysmon / EDR Events (JSON Array or NDJSON)</span>
            <textarea
              className="textarea mono"
              rows={4}
              placeholder='[{"event_id": 1, "pid": 4410, "image": "powershell.exe", "command_line": "powershell.exe -enc ..."}]'
              value={ingestEdr}
              onChange={(e) => setIngestEdr(e.target.value)}
            />
          </label>
          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
            <button type="button" className="btn" onClick={() => setIngestOpen(false)}>
              Cancel
            </button>
            <button type="submit" className="btn btn-cobalt">
              Dissect &amp; Open Case Tab
            </button>
          </div>
        </form>
      </dialog>

      {/* Quick Jump ⌘K Palette */}
      <dialog
        ref={paletteRef}
        className="cb-dialog"
        aria-label="Quick Jump Command Palette"
        onClose={() => setPaletteOpen(false)}
        onClick={handleDialogBackdropClick}
        {...({ closedby: 'any' } as Record<string, string>)}
      >
        <div
          style={{
            padding: '12px 14px',
            borderBlockEnd: '1px solid var(--border-strong)',
            display: 'flex',
            alignItems: 'center',
            gap: 8,
          }}
        >
          <Search size={15} color="var(--muted)" />
          <input
            type="search"
            value={paletteQuery}
            onChange={(e) => setPaletteQuery(e.target.value)}
            placeholder="Jump to case tab, STIX 2.1 export, custody check, or tuning…"
            aria-label="Command palette search"
            style={{
              flex: 1,
              border: 'none',
              outline: 'none',
              background: 'transparent',
              color: 'var(--text)',
              font: 'inherit',
            }}
          />
          <button
            type="button"
            className="btn"
            aria-label="Close command palette"
            onClick={() => setPaletteOpen(false)}
          >
            <X size={13} />
          </button>
        </div>
        <div style={{ padding: 8, maxHeight: 300, overflowY: 'auto' }}>
          {paletteItems.map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => {
                void item.run();
                setPaletteOpen(false);
              }}
              style={{
                width: '100%',
                textAlign: 'start',
                border: 'none',
                background: 'transparent',
                padding: '8px 10px',
                borderRadius: 6,
                color: 'inherit',
                font: 'inherit',
                cursor: 'pointer',
                display: 'flex',
                alignItems: 'center',
                gap: 8,
              }}
            >
              <span className="badge">{item.group}</span>
              <span style={{ fontSize: '0.82rem', fontWeight: 600 }}>{item.label}</span>
            </button>
          ))}
        </div>
      </dialog>

      {toast && (
        <div role="status" aria-live="polite" className="cb-toast">
          {toast}
        </div>
      )}
    </>
  );
}

export default App;
