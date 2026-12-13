function fmtTime(ts) {
  if (!ts) return "—";
  const d = new Date(Number(ts) > 1e12 ? Number(ts) : Number(ts) * 1000);
  return Number.isNaN(d.getTime()) ? String(ts) : d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

export default function AuditTimeline({ entries = [] }) {
  return (
    <section className="panel" aria-label="Hash-Chained Containment Audit Timeline">
      <div className="panel__header">
        <div>
          <h2 className="panel__title">Hash-Chained Containment Audit Timeline</h2>
          <p className="panel__subtitle">
            Tamper-evident SHA-256 chain from <code>containment_audit.jsonl</code> via Cloud API <code>/api/containment/audit</code> (FR9 metadata only).
          </p>
        </div>
        <span className="badge">{entries.length} entries</span>
      </div>

      {entries.length === 0 ? (
        <div className="empty-note">
          No containment audit entries recorded yet. Automatic escalations, verify-and-relax step-downs, and admin overrides appear here.
        </div>
      ) : (
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Time</th>
                <th>Device</th>
                <th>Transition</th>
                <th>Tier / Flags</th>
                <th>Selection Reason</th>
                <th>Reload</th>
                <th>Chain Hash</th>
              </tr>
            </thead>
            <tbody>
              {entries.slice(0, 15).map((e, idx) => (
                <tr key={`${e.entry_hash || e.timestamp || idx}-${idx}`}>
                  <td className="mono" style={{ color: "var(--text-secondary)" }}>{fmtTime(e.timestamp)}</td>
                  <td>
                    <strong className="mono">{e.device_id || "—"}</strong>
                    {e.criticality_class && <span className="badge" style={{ marginLeft: 6 }}>{e.criticality_class}</span>}
                  </td>
                  <td className="mono">
                    <span style={{ color: "var(--text-secondary)" }}>{e.old_level || "—"}</span>
                    {" → "}
                    <strong>{e.new_level || "—"}</strong>
                  </td>
                  <td>
                    <div style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
                      {e.evidence_tier && <span className="badge badge--blue">{e.evidence_tier}</span>}
                      {e.cap_applied && <span className="badge badge--amber">CAP</span>}
                      {e.admin_override && <span className="badge badge--red">ADMIN</span>}
                      {!e.evidence_tier && !e.cap_applied && !e.admin_override && <span className="mono" style={{ color: "var(--text-muted)" }}>—</span>}
                    </div>
                  </td>
                  <td className="mono" style={{ color: "var(--text-secondary)", maxWidth: 360 }}>
                    {e.selection_reason || (e.trigger_evidence && e.trigger_evidence.reason) || (e.admin_override ? "Admin override" : "—")}
                  </td>
                  <td className="mono" style={{ color: "var(--text-secondary)", whiteSpace: "nowrap" }}>
                    {typeof e.reload_latency_ms === "number" ? `${e.reload_latency_ms} ms` : "—"}
                  </td>
                  <td className="mono" style={{ color: "var(--text-muted)" }}>
                    {e.entry_hash ? `${String(e.entry_hash).slice(0, 12)}…` : "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
