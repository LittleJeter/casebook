import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  BookmarkPlus,
  CheckCircle2,
  ChevronRight,
  Cpu,
  Sparkles,
  Terminal,
} from 'lucide-react';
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

function describeProcessInPlainEnglish(proc: FlattenedProcess): string {
  const exe = proc.executable.toLowerCase();
  const flags = proc.lineage_flags;
  if (flags.includes('LSASS_MEMORY_ACCESS')) {
    return 'Dumped Windows login memory (LSASS) to steal passwords or active session tokens.';
  }
  if (proc.deobfuscation.was_obfuscated) {
    return 'Ran a scrambled command using Base64 encoding or extra symbols (^ / `) to hide what it downloads.';
  }
  if (flags.includes('SCHEDULED_TASK_PERSISTENCE') || flags.includes('REGISTRY_RUN_PERSISTENCE')) {
    return 'Created an automatic startup task so the malware keeps running even if the computer restarts.';
  }
  if (flags.includes('LOLBIN_EXTERNAL_EGRESS')) {
    return 'Used a built-in Windows program to connect out to an external server on the internet.';
  }
  if (exe === 'winword.exe' || exe === 'outlook.exe' || exe === 'explorer.exe') {
    return 'Standard user app where the email or attachment was opened.';
  }
  if (exe === 'msedge.exe') {
    return 'Web browser opened when the user clicked the link inside the email.';
  }
  return 'Standard program execution recorded on the workstation.';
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
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div className="two-col-stage">
        {/* Left: Friendly Step-by-Step Program Chain */}
        <section className="story-card" aria-label="Step-by-Step Computer Activity">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, marginBottom: 6 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <Cpu size={18} color="var(--brand)" />
              <h2 style={{ margin: 0, fontSize: '1.06rem' }}>What Opened What on the PC</h2>
            </div>
            <span className="pill pill-brand">{processes.length} steps</span>
          </div>
          <p style={{ margin: '0 0 14px', fontSize: '0.85rem', color: 'var(--muted)' }}>
            Click any program below to translate what it did in plain English.
          </p>

          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            {processes.map((proc, index) => {
              const deob = proc.deobfuscation;
              const isSelected = selected?.process_guid === proc.process_guid;
              const isRisky =
                deob.was_obfuscated ||
                proc.lineage_flags.length > 0 ||
                deob.suspicious_markers.length > 0;

              return (
                <div
                  key={proc.process_guid}
                  style={{ paddingInlineStart: Math.min(proc.depth * 14, 42) }}
                >
                  <button
                    type="button"
                    className="proc-story-btn"
                    data-selected={isSelected ? 'true' : 'false'}
                    onClick={() => setSelectedGuid(proc.process_guid)}
                  >
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 3, minWidth: 0 }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 7, flexWrap: 'wrap' }}>
                        <span className="pill" style={{ padding: '1px 8px', fontSize: '0.7rem' }}>
                          #{index + 1}
                        </span>
                        <strong style={{ fontSize: '0.92rem' }}>{proc.executable}</strong>
                        {deob.was_obfuscated && (
                          <span className="pill pill-danger">Hidden Script</span>
                        )}
                        {proc.lineage_flags.includes('LSASS_MEMORY_ACCESS') && (
                          <span className="pill pill-danger">Password Theft</span>
                        )}
                        {(proc.lineage_flags.includes('SCHEDULED_TASK_PERSISTENCE') ||
                          proc.lineage_flags.includes('REGISTRY_RUN_PERSISTENCE')) && (
                          <span className="pill pill-warn">Auto-Startup</span>
                        )}
                        {!isRisky && <span className="pill pill-safe">Normal App</span>}
                      </div>
                      <span style={{ fontSize: '0.79rem', color: 'var(--muted)' }}>
                        {describeProcessInPlainEnglish(proc)}
                      </span>
                    </div>
                    <ChevronRight size={16} color="var(--muted)" style={{ flexShrink: 0 }} />
                  </button>
                </div>
              );
            })}
          </div>
        </section>

        {/* Right: Plain-English Command Translator */}
        {selected && (
          <section className="story-card" aria-label="Selected Program Translator">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap', marginBottom: 12 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <Terminal size={18} color="var(--brand)" />
                <h2 style={{ margin: 0, fontSize: '1.06rem' }}>
                  Program Details: {selected.executable}
                </h2>
              </div>
              <button
                type="button"
                className="btn"
                onClick={() =>
                  void onPin({
                    artifact_type: selected.deobfuscation.decoded_command
                      ? 'decoded_payload'
                      : 'process_command',
                    label: `${selected.executable} (PID ${selected.pid})`,
                    content_excerpt:
                      selected.deobfuscation.decoded_command ??
                      selected.deobfuscation.raw_command,
                  })
                }
              >
                <BookmarkPlus size={14} /> Save to Evidence
              </button>
            </div>

            <div className="soft-box" style={{ marginBottom: 12 }}>
              <div style={{ fontWeight: 700, fontSize: '0.9rem' }}>What this step means</div>
              <div style={{ fontSize: '0.86rem', color: 'var(--muted)' }}>
                {describeProcessInPlainEnglish(selected)}
              </div>
              <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginTop: 4 }}>
                <span className="pill">User: {selected.user}</span>
                <span className="pill mono">PID {selected.pid}</span>
                {selected.deobfuscation.lolbin_mitre_id && (
                  <span className="pill pill-brand mono">
                    MITRE {selected.deobfuscation.lolbin_mitre_id}
                  </span>
                )}
              </div>
            </div>

            {selected.deobfuscation.decoded_command ? (
              <div className="soft-box" style={{ background: 'var(--danger-soft)', marginBottom: 12 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontWeight: 750, color: 'var(--danger)' }}>
                  <Sparkles size={15} /> Automatically Unscrambled Script
                </div>
                <pre className="code-box" style={{ background: 'var(--surface)' }}>
                  {selected.deobfuscation.decoded_command}
                </pre>
              </div>
            ) : (
              <div style={{ marginBottom: 12 }}>
                <div style={{ fontSize: '0.79rem', fontWeight: 700, color: 'var(--muted)', marginBottom: 5 }}>
                  Command Executed
                </div>
                <pre className="code-box">{selected.deobfuscation.raw_command}</pre>
              </div>
            )}

            {selected.deobfuscation.decoded_command && (
              <details className="tech-disclosure">
                <summary>Show original scrambled command line</summary>
                <pre className="code-box" style={{ maxHeight: 120 }}>
                  {selected.deobfuscation.raw_command}
                </pre>
              </details>
            )}
          </section>
        )}
      </div>

      {/* Triggered Detections in Friendly Cards */}
      <section className="story-card" aria-label="Matched Security Detections">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 12 }}>
          {detections.length === 0 ? (
            <CheckCircle2 size={19} color="var(--safe)" />
          ) : (
            <AlertTriangle size={19} color="var(--danger)" />
          )}
          <h2 style={{ margin: 0, fontSize: '1.04rem' }}>
            {detections.length === 0
              ? 'Zero Security Rules Triggered (Clean Activity)'
              : `Security Rules Triggered (${detections.filter((d) => !d.suppressed).length} Active)`}
          </h2>
        </div>

        {detections.length > 0 && (
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 300px), 1fr))',
              gap: 10,
            }}
          >
            {detections.map((hit) => (
              <div
                key={hit.rule_id}
                className="soft-box"
                style={{ opacity: hit.suppressed ? 0.65 : 1 }}
              >
                <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
                  <span
                    className={`pill ${
                      hit.suppressed
                        ? ''
                        : hit.severity === 'critical'
                          ? 'pill-danger'
                          : 'pill-warn'
                    }`}
                  >
                    {hit.suppressed ? 'Muted by Tuning' : `${hit.severity} risk`}
                  </span>
                  <span className="pill pill-brand mono">{hit.mitre_technique}</span>
                  <span className="mono" style={{ fontSize: '0.75rem', color: 'var(--muted)' }}>
                    {hit.rule_id}
                  </span>
                </div>
                <strong style={{ fontSize: '0.9rem' }}>{hit.rule_name}</strong>
                <div style={{ fontSize: '0.82rem', color: 'var(--muted)' }}>{hit.evidence}</div>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
