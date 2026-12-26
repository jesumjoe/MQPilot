import { useState, useEffect } from "react";

const POLICY_ORDER = ["P0", "P1", "P2", "P3", "P5", "P4_uncapped", "P4"];

function VerdictBadge({ verdict }) {
  const v = verdict || "N/A";
  const cls =
    v === "PASS" ? "flat-badge--green" : v === "PARTIAL" ? "flat-badge--amber" : v === "FAIL" ? "flat-badge--red" : "";
  return <span className={`flat-badge ${cls}`}>{v}</span>;
}

export default function EvaluationLabWorkspace() {
  const [evalSum, setEvalSum] = useState(null);
  const [mlCmp, setMlCmp] = useState(null);
  const [err, setErr] = useState(null);

  useEffect(() => {
    Promise.all([
      fetch("/api/eval/summary").then((r) => (r.ok ? r.json() : null)),
      fetch("/api/ml/comparison").then((r) => (r.ok ? r.json() : null)),
    ])
      .then(([es, mc]) => {
        setEvalSum(es);
        setMlCmp(mc);
      })
      .catch((e) => setErr(String(e)));
  }, []);

  if (err) {
    return <div className="panel"><p className="txt-red">Failed to load evaluation artifacts: {err}</p></div>;
  }
  if (!evalSum) {
    return <div className="panel"><p className="muted">Loading preregistered evaluation artifacts…</p></div>;
  }

  const v1 = evalSum.v1 || {};
  const v2 = evalSum.v2 || {};
  const v2Sums = v2.summaries || {};
  const pts = POLICY_ORDER.filter((k) => v2Sums[k]).map((k) => ({
    key: k,
    col: Number(v2Sums[k].collateral_score || 0),
    sup: Number(v2Sums[k].attack_suppression_pct || 0),
    viols: Number(v2Sums[k].cap_violations || 0),
    colEq: Number(v2Sums[k].equal_collateral_score || 0),
    syncCol: Number(v2Sums[k].normal_sync_collateral || 0),
    det: `${v2Sums[k].detected_instances ?? 0}/${v2Sums[k].total_instances ?? 0}`,
  }));
  const maxCol = Math.max(1000, ...pts.map((p) => p.col));

  const h2 = v2.h2 || {};
  const h2P3 = v2.h2_p3_vs_p4 || {};
  const h1 = v2.exp2_h1 || {};
  const exp2Recs = Array.isArray(v2.exp2_records) ? v2.exp2_records : [];

  return (
    <div className="workspace-stack">
      {/* V1 vs V2 Scorecard */}
      <section className="panel" aria-label="V1 vs V2 Verdict Scorecard">
        <div className="panel__head">
          <div>
            <h2 className="panel__title">Preregistered Verdict Scorecard (V1 vs. V2)</h2>
            <p className="panel__sub">
              Read-only verified artifacts served via <code className="mono">GET /api/eval/summary</code> — zero fabricated metrics.
            </p>
          </div>
        </div>
        <table className="data-table mono">
          <thead>
            <tr>
              <th>Hypothesis</th>
              <th>V1 ({v1.freeze_tag || "prereg-freeze"})</th>
              <th>V2 ({v2.freeze_tag || "v2-prereg-freeze"})</th>
            </tr>
          </thead>
          <tbody>
            {["H1", "H2", "H3_weighted", "H3_equal"].map((hk) => (
              <tr key={hk}>
                <td><strong>{hk}</strong></td>
                <td><VerdictBadge verdict={v1.verdicts?.[hk]} /></td>
                <td><VerdictBadge verdict={v2.verdicts?.[hk]} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      {/* Pareto Frontier & Policy Table */}
      {pts.length > 0 && (
        <section className="panel" aria-label="V2 Pareto Frontier">
          <div className="panel__head">
            <div>
              <h2 className="panel__title">V2 Exp 1 — Pareto Frontier (Collateral vs. Attack Suppression %)</h2>
              <p className="panel__sub">Blue/Green = Cap-compliant (0 violations) · Red = Cap-violating</p>
            </div>
          </div>
          <div className="split-2">
            <svg viewBox="0 0 500 280" className="pareto-svg" role="img" aria-label="Pareto frontier scatter chart">
              <line x1="56" y1="20" x2="56" y2="236" stroke="#3a4150" />
              <line x1="56" y1="236" x2="478" y2="236" stroke="#3a4150" />
              {[0, 25, 50, 75, 100].map((tick) => {
                const y = 236 - (tick / 100) * 206;
                return (
                  <g key={tick}>
                    <line x1="52" y1={y} x2="478" y2={y} stroke="#212630" strokeDasharray="3 3" />
                    <text x="46" y={y + 4} textAnchor="end" fill="#8b949e" fontSize="9.5" fontFamily="monospace">{tick}%</text>
                  </g>
                );
              })}
              <text x="267" y="268" textAnchor="middle" fill="#8b949e" fontSize="10" fontFamily="monospace">
                Weighted Collateral Score (lower is better → left)
              </text>
              {pts.map((p) => {
                const cx = 56 + (p.col / maxCol) * 410;
                const cy = 236 - (p.sup / 100) * 206;
                const isP4 = p.key === "P4";
                const color = p.viols > 0 ? "#f85149" : isP4 ? "#58a6ff" : "#3fb950";
                return (
                  <g key={p.key}>
                    <circle
                      cx={Number.isFinite(cx) ? cx : 56}
                      cy={Number.isFinite(cy) ? cy : 236}
                      r={isP4 ? 7 : 5}
                      fill={color}
                      stroke={isP4 ? "#e6edf3" : "none"}
                      strokeWidth="1.5"
                    />
                    <text
                      x={Math.min(448, (Number.isFinite(cx) ? cx : 56) + 9)}
                      y={(Number.isFinite(cy) ? cy : 236) + 4}
                      fill={isP4 ? "#e6edf3" : "#8b949e"}
                      fontSize="10"
                      fontWeight={isP4 ? "700" : "400"}
                      fontFamily="monospace"
                    >
                      {p.key}
                    </text>
                  </g>
                );
              })}
            </svg>
            <table className="data-table mono">
              <thead>
                <tr><th>Policy</th><th>CapV</th><th>Col (wt)</th><th>Col (eq)</th><th>Sup%</th><th>Det</th><th>Sync</th></tr>
              </thead>
              <tbody>
                {pts.map((p) => (
                  <tr key={p.key} className={p.key === "P4" ? "row-highlight" : ""}>
                    <td><strong>{p.key}</strong></td>
                    <td className={p.viols > 0 ? "txt-red" : "txt-green"}>{p.viols}</td>
                    <td>{p.col.toFixed(1)}</td>
                    <td>{p.colEq.toFixed(1)}</td>
                    <td>{p.sup.toFixed(2)}%</td>
                    <td>{p.det}</td>
                    <td>{p.syncCol.toFixed(1)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* H2 C1/C2 Cap Ablation */}
      {v2.h2 && (
        <section className="panel" aria-label="H2 C1/C2 Cap Ablation">
          <div className="panel__head">
            <h2 className="panel__title">V2 Exp 3 — H2 C1/C2 Criticality Cap Ablation</h2>
            <VerdictBadge verdict={h2.verdict} />
          </div>
          <div className="ablation-bars mono">
            {[
              { label: `P4_uncapped (${h2.p4_uncapped_c1c2_cap_violations ?? 0} viols)`, val: Number(h2.p4_uncapped_c1c2_collateral || 0), color: "#f85149" },
              { label: `P4 capped (${h2.p4_cap_violations ?? 0} viols)`, val: Number(h2.p4_c1c2_collateral || 0), color: "#3fb950" },
              { label: `P3 continuity (${h2P3.p4_uncapped_c1c2_cap_violations ?? 0} viols)`, val: Number(h2P3.p4_uncapped_c1c2_collateral || 0), color: "#d29922" },
            ].map((bar) => {
              const denom = Math.max(1, Number(h2.p4_uncapped_c1c2_collateral || 1));
              const pct = Math.min(100, (bar.val / denom) * 100);
              return (
                <div key={bar.label} className="ablation-row">
                  <div className="ablation-label">{bar.label}</div>
                  <div className="ablation-track">
                    <div className="ablation-fill" style={{ width: `${pct}%`, background: bar.color }} />
                  </div>
                  <div className="ablation-val">{bar.val.toFixed(1)}</div>
                </div>
              );
            })}
            <p className="muted" style={{ marginTop: "6px" }}>
              C1/C2 collateral reduction (<code className="mono">P4</code> vs <code className="mono">P4_uncapped</code>):{" "}
              <strong className="txt-green">{Number(h2.c1c2_collateral_reduction_pct ?? 0).toFixed(2)}%</strong>
            </p>
          </div>
        </section>
      )}

      {/* H1 Exp 2 Predicted vs Actual */}
      {v2.exp2_available && (
        <section className="panel" aria-label="H1 Impact Preview Breakdown">
          <div className="panel__head">
            <div>
              <h2 className="panel__title">V2 Exp 2 — H1 Impact Preview Accuracy (Seeds 7401–7405, n=20)</h2>
              <p className="panel__sub mono">
                MAE={h1.overall?.mae} (CI95={JSON.stringify(h1.overall?.mae_ci95)}) · RMSE={h1.overall?.rmse} ·{" "}
                Naive_Zero MAE={h1.naive_zero?.mae} · Naive_LevelMean MAE={h1.naive_level_mean?.mae} ·{" "}
                Δ={h1.mae_reduction_vs_best_naive_pct}%
              </p>
            </div>
            <VerdictBadge verdict={h1.verdict} />
          </div>
          <table className="data-table mono">
            <thead>
              <tr><th>Seed</th><th>Lvl</th><th>Class</th><th>Device</th><th>Scenario</th><th>Pred</th><th>Actual</th><th>|Err|</th></tr>
            </thead>
            <tbody>
              {exp2Recs.map((r, i) => (
                <tr key={`${r.seed}-${r.level}-${i}`}>
                  <td>{r.seed}</td>
                  <td>L{r.level}</td>
                  <td>{r.class}</td>
                  <td>{r.device_id}</td>
                  <td>{r.scenario_id}</td>
                  <td>{r.pred}</td>
                  <td>{r.actual}</td>
                  <td className={Math.abs(r.pred - r.actual) > 15 ? "txt-red" : ""}>
                    {Math.abs(Number(r.pred) - Number(r.actual)).toFixed(2)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}

      {/* Hybrid ML Comparison */}
      {mlCmp && (
        <section className="panel" aria-label="Hybrid ML Benchmark">
          <div className="panel__head">
            <h2 className="panel__title">Edge M2 (v1.0) vs. Cloud IsolationForest (cloud_v2)</h2>
          </div>
          <table className="data-table mono">
            <thead>
              <tr><th>Split</th><th>Model</th><th>Precision</th><th>Recall</th><th>F1</th><th>FA/dev-h</th><th>Sync FA</th></tr>
            </thead>
            <tbody>
              {["v1_held_out", "v2_unseen"].map((split) =>
                ["edge_m2", "cloud_iforest"].map((mdl) => {
                  const m = mlCmp[split]?.[mdl] || {};
                  return (
                    <tr key={`${split}-${mdl}`}>
                      <td>{split}</td>
                      <td>{mdl}</td>
                      <td>{Number(m.precision ?? 0).toFixed(4)}</td>
                      <td>{Number(m.recall ?? 0).toFixed(4)}</td>
                      <td><strong>{Number(m.f1 ?? 0).toFixed(4)}</strong></td>
                      <td>{Number(m.fa_per_dev_h ?? 0).toFixed(4)}</td>
                      <td>{m.normal_sync_fas ?? 0}</td>
                    </tr>
                  );
                }),
              )}
            </tbody>
          </table>
        </section>
      )}
    </div>
  );
}
