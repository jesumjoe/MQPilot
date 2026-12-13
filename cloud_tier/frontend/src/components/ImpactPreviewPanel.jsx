const CLASS_DESC = {
  C1: "C1 Critical · Cap L2",
  C2: "C2 Important · Cap L3",
  C3: "C3 Non-Critical · Cap L4",
};

function fmtTime(ts) {
  if (!ts) return "—";
  const d = new Date(Number(ts) > 1e12 ? Number(ts) : Number(ts) * 1000);
  return Number.isNaN(d.getTime()) ? String(ts) : d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

export default function ImpactPreviewPanel({ devices, selectedId, onSelect }) {
  const device = devices.find((d) => d.id === selectedId) || devices[0];

  if (!device) {
    return (
      <section className="panel" aria-label="Impact Preview and Action Selection">
        <div className="panel__header">
          <div>
            <h2 className="panel__title">Impact Preview &amp; Action Selection</h2>
            <p className="panel__subtitle">Candidate L1–L4 collateral replay, Evidence × Criticality ceiling, and Verify-and-Relax progression.</p>
          </div>
        </div>
        <div className="empty-note">Waiting for device telemetry from Cloud API…</div>
      </section>
    );
  }

  const previewVector = Array.isArray(device.latest_preview_vector) ? device.latest_preview_vector : [];
  const relaxHistory = Array.isArray(device.relax_history) ? device.relax_history : [];
  const chosenLevel = device.chosen_level || device.containment_level || "L0_OBSERVE";
  const capLabel = CLASS_DESC[device.criticality_class] || `${device.criticality_class} · Cap L${device.max_auto_level ?? 2}`;
  const planesText = (device.triggered_planes && device.triggered_planes.length > 0)
    ? device.triggered_planes.join(" + ")
    : "none";

  return (
    <section className="panel" aria-label="Impact Preview and Action Selection">
      <div className="panel__header">
        <div>
          <h2 className="panel__title">Impact Preview &amp; Action Selection — {device.name}</h2>
          <p className="panel__subtitle">
            Read-only Cloud API view · L1–L4 header-only collateral prediction, Evidence × Criticality ceiling, and Verify-and-Relax steps.
          </p>
        </div>
        <div className="device-tabs" role="tablist" aria-label="Select device to inspect">
          {devices.map((d) => (
            <button
              key={d.id}
              type="button"
              role="tab"
              aria-selected={d.id === device.id}
              className={`device-tab ${d.id === device.id ? "device-tab--active" : ""}`}
              onClick={() => onSelect(d.id)}
            >
              {d.name}
            </button>
          ))}
        </div>
      </div>

      {/* Concise Decision Metadata Strip */}
      <div className="meta-strip">
        <div className="meta-cell">
          <span className="meta-cell__label">Chosen Action</span>
          <span className="meta-cell__val mono">
            {chosenLevel}
            {chosenLevel !== "L0_OBSERVE" && <span className="badge badge--blue">ACTIVE</span>}
          </span>
        </div>

        <div className="meta-cell">
          <span className="meta-cell__label">Evidence Tier &amp; Planes</span>
          <span className="meta-cell__val">
            <span className={`badge ${device.evidence_tier ? "badge--blue" : ""}`}>
              {device.evidence_tier || "E0"}
            </span>
            <span className="meta-cell__val--mono">{planesText}</span>
          </span>
        </div>

        <div className="meta-cell">
          <span className="meta-cell__label">Criticality &amp; Effective Cap</span>
          <span className="meta-cell__val">
            <span className="mono">{capLabel}</span>
            {device.effective_max_level != null && (
              <span className="badge">Eff L{device.effective_max_level}</span>
            )}
            {device.cap_applied && <span className="badge badge--amber">CAP BOUNDED</span>}
            {device.admin_locked && <span className="badge badge--red">ADMIN LOCKED</span>}
          </span>
        </div>

        <div className="meta-cell">
          <span className="meta-cell__label">Device State &amp; Trust</span>
          <span className="meta-cell__val mono">
            {device.state} · {device.trust_score}/100
          </span>
        </div>

        <div className="meta-cell meta-cell--full">
          <span className="meta-cell__label">Selection Reason</span>
          <span className="meta-cell__val--mono">
            {device.selection_reason || "No automatic containment triggered — device observing at L0_OBSERVE."}
          </span>
        </div>
      </div>

      {/* L1-L4 Predicted Collateral Table + Verify-and-Relax Steps */}
      <div className="hero-split">
        <div className="sub-panel">
          <div className="sub-panel__title">
            <span>Candidate Levels (L1–L4) — Predicted Collateral</span>
            <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
              Cap: L{device.max_auto_level ?? 2}
            </span>
          </div>

          {previewVector.length === 0 ? (
            <div className="empty-note">
              Idle at <code className="mono">L0_OBSERVE</code>. Candidate L1–L4 predicted collateral appears here when an automatic containment decision runs.
            </div>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Level</th>
                    <th>Normal Blocked</th>
                    <th>Abnormal Blocked</th>
                    <th>Suppression</th>
                    <th>Heartbeat</th>
                    <th>Command</th>
                    <th>Decision</th>
                  </tr>
                </thead>
                <tbody>
                  {previewVector.map((row) => {
                    const isChosen = row.level_name === chosenLevel;
                    const overCap = row.level > (device.max_auto_level ?? 4);
                    const pct = typeof row.suppression_pct === "number" ? row.suppression_pct : 0;
                    return (
                      <tr key={row.level} className={isChosen ? "row--chosen" : overCap ? "row--capped" : ""}>
                        <td className="mono" style={{ fontWeight: 600 }}>{row.level_name}</td>
                        <td className="mono">{row.normal_messages_blocked} / {row.normal_messages_total ?? "—"}</td>
                        <td className="mono">{row.abnormal_messages_blocked} / {row.abnormal_messages_total ?? "—"}</td>
                        <td>
                          <div className="supp-cell">
                            <div className="supp-bar">
                              <div className="supp-bar__fill" style={{ width: `${Math.max(0, Math.min(100, pct))}%` }} />
                            </div>
                            <span>{pct.toFixed(1)}%</span>
                          </div>
                        </td>
                        <td>
                          <span className={`badge ${row.heartbeat_preserved ? "badge--green" : "badge--red"}`}>
                            {row.heartbeat_preserved ? "Preserved" : "Blocked"}
                          </span>
                        </td>
                        <td>
                          <span className={`badge ${row.command_preserved ? "badge--green" : "badge--red"}`}>
                            {row.command_preserved ? "Preserved" : "Blocked"}
                          </span>
                        </td>
                        <td>
                          {isChosen && <span className="badge badge--blue">CHOSEN</span>}
                          {!isChosen && overCap && <span className="badge badge--amber">ABOVE CAP</span>}
                          {!isChosen && !overCap && <span className="badge">Candidate</span>}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="sub-panel">
          <div className="sub-panel__title">
            <span>Verify-and-Relax Progression</span>
            <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
              {relaxHistory.length} steps
            </span>
          </div>

          {relaxHistory.length === 0 ? (
            <div className="empty-note">
              No escalation or relaxation transitions recorded yet for {device.name}.
            </div>
          ) : (
            <ol className="relax-timeline">
              {relaxHistory.map((step, idx) => (
                <li key={`${step.timestamp}-${idx}`} className={`relax-step relax-step--${step.direction || "hold"}`}>
                  <div className="relax-step__row">
                    <span className={`badge ${step.direction === "relax" ? "badge--green" : step.direction === "escalate" ? "badge--amber" : ""}`}>
                      {step.direction === "relax" ? "RELAX" : step.direction === "escalate" ? "ESCALATE" : "HOLD"}
                    </span>
                    <span className="mono" style={{ fontWeight: 600 }}>
                      {step.old_level} → {step.new_level}
                    </span>
                    {step.evidence_tier && <span className="badge badge--blue">{step.evidence_tier}</span>}
                    <span className="relax-step__time">{fmtTime(step.timestamp)}</span>
                  </div>
                  {step.reason && <div className="relax-step__reason">{step.reason}</div>}
                  {step.entry_hash && <div className="relax-step__hash">sha256: {step.entry_hash}…</div>}
                </li>
              ))}
            </ol>
          )}
        </div>
      </div>
    </section>
  );
}
