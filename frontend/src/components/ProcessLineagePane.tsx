import { useEffect, useState } from 'react';
import { Cpu, FileWarning, Pin, ShieldAlert, Terminal } from 'lucide-react';
import type { DetectionHit, FlattenedProcess } from '../types/casebook';

interface ProcessLineagePaneProps {
  processes: FlattenedProcess[];
  detections: DetectionHit[];
  onPin: (payload: {
    artifact_type: string;
    label: string;
    content_excerpt: string;
    note?: string;
  }) => Promise<void>;
}

export function ProcessLineagePane({
  processes,
  detections,
  onPin,
}: ProcessLineagePaneProps) {
  const [selectedGuid, setSelectedGuid] = useState<string | null>(null);

  useEffect(() => {
    const obf = processes.find((p) => p.deobfuscation.was_obfuscated);
    const flagged = processes.find((p) => p.lineage_flags.length > 0);
    setSelectedGuid((obf ?? flagged ?? processes[0])?.process_guid ?? null);
  }, [processes]);

  const selected =
    processes.find((p) => p.process_guid === selectedGuid) ?? processes[0] ?? null;

  return (
    <section className="forensic-pane" aria-label="Sysmon Process Lineage & Script De-Obfuscator">
      <div className="pane-header">
        <div>
          <div className="pane-step-badge">STAGE II · ENDPOINT EXECUTION</div>
          <h2 className="pane-title">Sysmon Process-Lineage Tree &amp; De-Obfuscator</h2>
        </div>
        <span className="badge badge-cobalt mono">{processes.length} PROCESSES</span>
      </div>

      <div className="pane-body">
        {/* Hierarchical Indented Process Execution Tree */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
          {processes.map((proc) => {
            const deob = proc.deobfuscation;
            const isSelected = selected?.process_guid === proc.process_guid;
            const indentPx = Math.min(proc.depth * 16, 64);

            return (
              <div
                key={proc.process_guid}
                style={{ paddingInlineStart: indentPx, minWidth: 0 }}
              >
                <button
                  type="button"
                  className="proc-node-btn"
                  data-selected={isSelected ? 'true' : 'false'}
                  onClick={() => setSelectedGuid(proc.process_guid)}
                >
                  <div
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      gap: 6,
                      flexWrap: 'wrap',
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                      <span className="mono" style={{ color: 'var(--muted)', fontSize: '0.72rem' }}>
                        {proc.depth > 0 ? '└─' : '●'}
                      </span>
                      <strong className="mono" style={{ fontSize: '0.82rem' }}>
                        {proc.executable}
                      </strong>
                      <span className="badge mono">PID {proc.pid}</span>
                      {deob.is_lolbin && (
                        <span className="badge badge-violet mono">
                          LOLBIN · {deob.lolbin_mitre_id}
                        </span>
                      )}
                      {deob.was_obfuscated && (
                        <span className="badge badge-rose">OBFUSCATED</span>
                      )}
                      {proc.lineage_flags.includes('LSASS_MEMORY_ACCESS') && (
                        <span className="badge badge-rose">LSASS DUMP</span>
                      )}
                      {(proc.lineage_flags.includes('SCHEDULED_TASK_PERSISTENCE') ||
                        proc.lineage_flags.includes('REGISTRY_RUN_PERSISTENCE')) && (
                        <span className="badge badge-amber">PERSISTENCE</span>
                      )}
                    </div>
                    <span className="mono" style={{ fontSize: '0.68rem', color: 'var(--muted)' }}>
                      {proc.integrity_level}
                    </span>
                  </div>

                  <div
                    className="mono"
                    style={{
                      fontSize: '0.71rem',
                      color: 'var(--muted)',
                      overflow: 'hidden',
                      textOverflow: 'ellipsis',
                      whiteSpace: 'nowrap',
                      maxWidth: '100%',
                    }}
                  >
                    {deob.raw_command}
                  </div>
                </button>
              </div>
            );
          })}
        </div>

        {/* Selected Process Command & Deterministic De-Obfuscator Console */}
        {selected && (
          <div className="sub-card" style={{ borderColor: 'var(--border-strong)' }}>
            <div
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                gap: 8,
                flexWrap: 'wrap',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                <Terminal size={14} color="var(--cobalt)" />
                <strong className="mono" style={{ fontSize: '0.8rem' }}>
                  {selected.executable} (PID {selected.pid}) · {selected.user}
                </strong>
              </div>
              <button
                type="button"
                className="btn"
                style={{ padding: '3px 8px', fontSize: '0.7rem' }}
                onClick={() =>
                  void onPin({
                    artifact_type: selected.deobfuscation.decoded_command
                      ? 'decoded_payload'
                      : 'process_command',
                    label: `${selected.executable} (PID ${selected.pid})`,
                    content_excerpt:
                      selected.deobfuscation.decoded_command ??
                      selected.deobfuscation.raw_command,
                    note: `De-obfuscation steps: ${selected.deobfuscation.deobfuscation_steps.join(', ') || 'none (cleartext)'}`,
                  })
                }
              >
                <Pin size={11} /> Pin Process Evidence
              </button>
            </div>

            <div>
              <div className="kpi-lbl" style={{ marginBottom: 3 }}>
                RAW OBSERVED COMMAND LINE
              </div>
              <pre className="code-box" style={{ maxHeight: 110 }}>
                {selected.deobfuscation.raw_command}
              </pre>
            </div>

            {selected.deobfuscation.decoded_command && (
              <div>
                <div
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    gap: 6,
                    flexWrap: 'wrap',
                    marginBottom: 3,
                  }}
                >
                  <span className="kpi-lbl" style={{ color: 'var(--rose)' }}>
                    DE-OBFUSCATED CLEARTEXT PAYLOAD
                  </span>
                  <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                    {selected.deobfuscation.deobfuscation_steps.map((st) => (
                      <span key={st} className="badge badge-cobalt mono">
                        {st}
                      </span>
                    ))}
                  </div>
                </div>
                <pre
                  className="code-box"
                  style={{
                    borderColor: 'color-mix(in srgb, var(--rose) 45%, transparent)',
                    maxHeight: 130,
                  }}
                >
                  {selected.deobfuscation.decoded_command}
                </pre>
              </div>
            )}

            {(selected.files_created.length > 0 ||
              selected.registry_writes.length > 0 ||
              selected.process_access.length > 0) && (
              <div className="mono" style={{ fontSize: '0.71rem', display: 'grid', gap: 3 }}>
                {selected.files_created.map((f, i) => (
                  <div key={`f-${i}`}>
                    <FileWarning size={11} style={{ verticalAlign: 'middle' }} />{' '}
                    <strong>File Created:</strong> {f.target_filename}
                  </div>
                ))}
                {selected.registry_writes.map((r, i) => (
                  <div key={`r-${i}`}>
                    <Cpu size={11} style={{ verticalAlign: 'middle' }} />{' '}
                    <strong>Registry Set:</strong> {r.target_object} → {r.details}
                  </div>
                ))}
                {selected.process_access.map((pa, i) => (
                  <div key={`pa-${i}`} style={{ color: 'var(--rose)', fontWeight: 700 }}>
                    <strong>Sysmon EventID 10 (ProcessAccess):</strong> {pa.target_image} (
                    {pa.granted_access})
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {/* MITRE ATT&CK Detection Hits */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
          <div className="kpi-lbl">
            TRIGGERED DETECTION-AS-CODE HITS ({detections.filter((d) => !d.suppressed).length} ACTIVE)
          </div>
          {detections.length === 0 ? (
            <div className="sub-card" style={{ color: 'var(--muted)', fontSize: '0.78rem' }}>
              Zero YAML detection rules fired on this case (clean baseline / benign telemetry).
            </div>
          ) : (
            detections.map((hit) => (
              <div
                key={hit.rule_id}
                className="sub-card"
                style={{ opacity: hit.suppressed ? 0.62 : 1 }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                  <ShieldAlert
                    size={13}
                    color={hit.suppressed ? 'var(--muted)' : 'var(--rose)'}
                  />
                  <span
                    className={`badge ${
                      hit.suppressed
                        ? ''
                        : hit.severity === 'critical'
                          ? 'badge-rose'
                          : 'badge-amber'
                    }`}
                  >
                    {hit.suppressed ? 'TUNED / SUPPRESSED' : hit.severity}
                  </span>
                  <span className="badge mono">{hit.rule_id}</span>
                  <span className="badge badge-violet mono">{hit.mitre_technique}</span>
                </div>
                <strong style={{ fontSize: '0.81rem' }}>{hit.rule_name}</strong>
                <div className="mono" style={{ fontSize: '0.71rem', color: 'var(--muted)' }}>
                  {hit.evidence}
                </div>
                {hit.suppressed_by && (
                  <div style={{ fontSize: '0.71rem', color: 'var(--teal)' }}>
                    Suppressed by expiring tuning rule: {hit.suppressed_by}
                  </div>
                )}
              </div>
            ))
          )}
        </div>
      </div>
    </section>
  );
}
