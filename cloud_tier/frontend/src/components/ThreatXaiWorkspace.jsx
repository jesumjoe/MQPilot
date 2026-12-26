import { useState, useEffect } from "react";
import AlertFeed from "./AlertFeed";

export default function ThreatXaiWorkspace({ devices, selectedId, onSelect, alerts, lastUpdated }) {
  const [xai, setXai] = useState(null);
  const [posture, setPosture] = useState(null);
  const [loading, setLoading] = useState(false);

  const activeId = selectedId || (devices[0] ? devices[0].id : null);

  useEffect(() => {
    if (!activeId) return undefined;
    let alive = true;
    setLoading(true);
    Promise.all([
      fetch(`/api/devices/${activeId}/xai`).then((r) => (r.ok ? r.json() : null)),
      fetch("/api/posture").then((r) => (r.ok ? r.json() : null)),
    ])
      .then(([xData, pData]) => {
        if (!alive) return;
        setXai(xData);
        setPosture(pData);
      })
      .catch(() => {})
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [activeId, lastUpdated]);

  const l1 = xai?.layer_1_feature_attribution || {};
  const edgeM2 = l1.edge_m2 || {};
  const cloudShap = l1.cloud_iforest_shap || null;
  const l2 = xai?.layer_2_evidence_correlation || {};
  const l3 = xai?.layer_3_impact_decision || {};

  const topShap = Array.isArray(cloudShap?.top_features) ? cloudShap.top_features : [];
  const maxAbsShap = Math.max(
    0.0001,
    ...topShap.map((f) => (Number.isFinite(Number(f.abs_shap)) ? Number(f.abs_shap) : 0)),
  );

  return (
    <div className="workspace-stack">
      {/* Device Selector Bar */}
      <div className="selector-bar">
        <span className="section-label" style={{ margin: 0 }}>Investigate Device:</span>
        <div className="btn-row">
          {devices.map((d) => (
            <button
              key={d.id}
              type="button"
              className={`btn-action ${d.id === activeId ? "btn-action--primary" : ""}`}
              onClick={() => onSelect(d.id)}
            >
              {d.id}
            </button>
          ))}
        </div>
        {loading && <span className="muted mono" style={{ marginLeft: "auto" }}>refreshing…</span>}
      </div>

      {/* Layer 1: Feature-Level Attribution */}
      <section className="panel" aria-label="Layer 1 Feature-Level Attribution">
        <div className="panel__head">
          <div>
            <span className="flat-badge flat-badge--blue">LAYER 1 · FEATURE-LEVEL ATTRIBUTION</span>
            <h2 className="panel__title" style={{ marginTop: "6px" }}>
              Edge M2 Robust-Z vs. Cloud IsolationForest TreeSHAP · {activeId || "—"}
            </h2>
          </div>
        </div>
        <div className="split-2">
          <div className="subpanel">
            <div className="subpanel__title">
              Edge {edgeM2.model_name || "M2_robust_z"} v{edgeM2.model_version || "1.0"}
            </div>
            <div className="ctrl-meta mono">
              Anomaly Score: <strong>{Number(edgeM2.anomaly_score || 0).toFixed(2)}</strong>
            </div>
            {(edgeM2.top_deviations || []).length === 0 ? (
              <p className="muted">No active Edge M2 deviations (traffic within baseline).</p>
            ) : (
              <table className="data-table mono">
                <thead>
                  <tr><th>Feature</th><th>Observed</th><th>Baseline p50</th><th>Robust Z</th></tr>
                </thead>
                <tbody>
                  {edgeM2.top_deviations.map((r, i) => (
                    <tr key={`${r.feature}-${i}`}>
                      <td>{r.feature}</td>
                      <td>{Number(r.observed ?? 0).toFixed(3)}</td>
                      <td>{Number(r.baseline_median ?? 0).toFixed(3)}</td>
                      <td className="txt-amber">{Number(r.robust_z ?? 0).toFixed(2)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>

          <div className="subpanel">
            <div className="subpanel__title">
              Cloud {cloudShap?.model_name || "IsolationForest"} ({cloudShap?.model_version || "cloud_v2"}) · TreeSHAP
            </div>
            {!cloudShap ? (
              <p className="muted">
                Awaiting first native-window 19-feature vector for this device (cold start safe — zero SHAP error).
              </p>
            ) : (
              <>
                <div className="ctrl-meta mono">
                  Severity: <strong>{Number(cloudShap.severity_score ?? 0).toFixed(4)}</strong> ·{" "}
                  Base: <strong>{Number(cloudShap.base_value ?? 0).toFixed(3)}</strong> ·{" "}
                  Sum: <strong>{Number(cloudShap.shap_sum ?? 0).toFixed(3)}</strong> ·{" "}
                  Additivity Err: <strong>{Number(cloudShap.additivity_error ?? 0).toExponential(2)}</strong>
                </div>
                <svg viewBox={`0 0 460 ${Math.max(40, topShap.length * 32 + 16)}`} className="shap-svg" role="img" aria-label="TreeSHAP diverging contribution bar chart">
                  <line x1="250" y1="4" x2="250" y2={Math.max(36, topShap.length * 32 + 8)} stroke="#3a4150" strokeWidth="1" />
                  {topShap.map((f, idx) => {
                    const y = 10 + idx * 32;
                    const sv = Number.isFinite(Number(f.shap_value)) ? Number(f.shap_value) : 0;
                    const w = Math.max(2, (Math.abs(sv) / maxAbsShap) * 140);
                    const isAnom = sv < 0;
                    const x = isAnom ? 250 - w : 250;
                    return (
                      <g key={f.feature}>
                        <text x="4" y={y + 15} fill="#c9d1d9" fontSize="10" fontFamily="monospace">
                          {f.feature}
                        </text>
                        <rect
                          x={Number.isFinite(x) ? x : 250}
                          y={y + 3}
                          width={Number.isFinite(w) ? w : 0}
                          height="16"
                          rx="2"
                          fill={isAnom ? "#f85149" : "#3fb950"}
                          fillOpacity="0.8"
                        />
                        <text
                          x={isAnom ? 254 : Math.min(454, 254 + w)}
                          y={y + 15}
                          fill="#8b949e"
                          fontSize="9.5"
                          fontFamily="monospace"
                        >
                          {sv.toFixed(3)}
                        </text>
                      </g>
                    );
                  })}
                </svg>
                <div className="muted mono" style={{ fontSize: "0.78rem" }}>
                  Negative SHAP (red) shortens IsolationForest path length → pushes toward anomalous.
                </div>
              </>
            )}
          </div>
        </div>
      </section>

      {/* Layer 2: Multi-Plane Evidence Correlation */}
      <section className="panel" aria-label="Layer 2 Multi-Plane Evidence Correlation">
        <div className="panel__head">
          <div>
            <span className="flat-badge flat-badge--amber">LAYER 2 · MULTI-PLANE EVIDENCE CORRELATION</span>
            <h2 className="panel__title" style={{ marginTop: "6px" }}>
              Evidence Tier: {l2.evidence_tier || "E0"}
            </h2>
          </div>
        </div>
        <div className="corr-grid mono">
          <div className="corr-item">
            <span className="kpi-label">Triggered Planes</span>
            <span>{(l2.triggered_planes || []).length > 0 ? l2.triggered_planes.join(", ") : "none"}</span>
          </div>
          <div className="corr-item">
            <span className="kpi-label">Suricata SIDs</span>
            <span>{(l2.suricata_sids || []).length > 0 ? l2.suricata_sids.join(", ") : "none"}</span>
          </div>
          <div className="corr-item">
            <span className="kpi-label">Edge M2 Active</span>
            <span className={l2.edge_m2_active ? "txt-amber" : "muted"}>{String(Boolean(l2.edge_m2_active))}</span>
          </div>
          <div className="corr-item">
            <span className="kpi-label">Cloud IForest Active</span>
            <span className={l2.cloud_iforest_active ? "txt-amber" : "muted"}>{String(Boolean(l2.cloud_iforest_active))}</span>
          </div>
          <div className="corr-item">
            <span className="kpi-label">Contract / Canary</span>
            <span className={l2.contract_or_canary_active ? "txt-red" : "muted"}>{String(Boolean(l2.contract_or_canary_active))}</span>
          </div>
        </div>
      </section>

      {/* Layer 3: Deterministic C4 Explanation + Posture Advisor */}
      <section className="panel" aria-label="Layer 3 Impact-Aware Decision Explanation">
        <div className="panel__head">
          <div>
            <span className="flat-badge flat-badge--green">LAYER 3 · IMPACT-AWARE C4 DECISION EXPLANATION</span>
            <h2 className="panel__title" style={{ marginTop: "6px" }}>
              Deterministic Decision Summary ({l3.generated_by || "deterministic_template_v1"})
            </h2>
          </div>
        </div>
        <div className="split-2">
          <div className="subpanel">
            <div className="c4-block">
              <div className="kpi-label">1. What Happened</div>
              <p>{l3.what_happened?.summary || "—"}</p>
            </div>
            <div className="c4-block">
              <div className="kpi-label">2. Why We Think So</div>
              <p>{l3.why_we_think_so?.summary || "—"}</p>
            </div>
            <div className="c4-block">
              <div className="kpi-label">4. Recommended / Automatic Action</div>
              <p>{l3.recommended_action?.summary || "—"}</p>
            </div>
          </div>
          <div className="subpanel">
            <div className="kpi-label" style={{ marginBottom: "6px" }}>3. Containment Options (Impact Preview)</div>
            <table className="data-table mono">
              <thead>
                <tr><th>Level</th><th>Cap</th><th>Norm Blk</th><th>Abn Blk</th><th>Sup%</th></tr>
              </thead>
              <tbody>
                {(l3.containment_options || []).map((o) => (
                  <tr key={o.level}>
                    <td>L{o.level}</td>
                    <td>{o.within_criticality_cap ? "IN" : "OVER"}</td>
                    <td>{o.normal_messages_blocked}</td>
                    <td>{o.abnormal_messages_blocked}</td>
                    <td>{Number(o.suppression_pct || 0).toFixed(1)}%</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </section>

      <div className="split-2">
        <AlertFeed alerts={alerts} />
        <section className="panel" aria-label="Posture Advisor">
          <div className="panel__head">
            <h3 className="panel__title">Out-of-Band Posture Advisor</h3>
          </div>
          <div className="posture-list">
            {(posture?.recommendations || []).map((rec) => (
              <div key={rec.id} className="posture-card">
                <div className="posture-card__title">{rec.title}</div>
                <p className="posture-card__body">{rec.action}</p>
                {rec.visibility_tradeoff && (
                  <p className="posture-card__warn">{rec.visibility_tradeoff}</p>
                )}
              </div>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
}
