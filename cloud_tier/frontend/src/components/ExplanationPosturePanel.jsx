import { useState, useEffect } from "react";

export default function ExplanationPosturePanel({ selectedId, lastUpdated }) {
  const [explanation, setExplanation] = useState(null);
  const [posture, setPosture]         = useState(null);

  useEffect(() => {
    let active = true;
    fetch("/api/posture")
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => { if (active && data) setPosture(data); })
      .catch(() => {});
    return () => { active = false; };
  }, []);

  useEffect(() => {
    if (!selectedId) return;
    let active = true;
    fetch(`/api/devices/${encodeURIComponent(selectedId)}/explanation`)
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => { if (active && data) setExplanation(data); })
      .catch(() => {});
    return () => { active = false; };
  }, [selectedId, lastUpdated]);

  const wh = explanation?.what_happened;
  const wy = explanation?.why_we_think_so;
  const opts = explanation?.containment_options || [];
  const rec = explanation?.recommended_action;
  const postureItems = posture?.recommendations || [];
  const limitations = posture?.system_limitations || [];

  return (
    <div className="c4-grid">
      {/* Left: 4-Part Deterministic Operator Explanation */}
      <section className="panel" aria-label="Deterministic Device Explanation">
        <div className="panel__header">
          <div>
            <h2 className="panel__title">
              Deterministic Explanation {wh ? `— ${wh.device_name}` : ""}
            </h2>
            <p className="panel__subtitle">
              Templated 4-part decision rationale from <code>/api/devices/{selectedId || ":id"}/explanation</code> (no LLM, FR9 metadata only).
            </p>
          </div>
          <span className="badge">4-Part Template</span>
        </div>

        {!explanation ? (
          <div className="empty-note">Select a device to view its deterministic 4-part explanation.</div>
        ) : (
          <div className="expl-parts">
            <div className="expl-part">
              <div className="expl-part__head">
                <span className="expl-part__num">01</span>
                <span className="expl-part__title">What Happened</span>
                <span className="badge mono">{wh?.criticality_class} · {wh?.active_containment_level}</span>
              </div>
              <p className="expl-part__body">{wh?.summary}</p>
            </div>

            <div className="expl-part">
              <div className="expl-part__head">
                <span className="expl-part__num">02</span>
                <span className="expl-part__title">Why We Think So</span>
                <span className={`badge ${wy?.evidence_tier && wy.evidence_tier !== "E0" ? "badge--blue" : ""}`}>
                  {wy?.evidence_tier || "E0"}
                </span>
              </div>
              <p className="expl-part__body">{wy?.summary}</p>
              {wy?.counterfactual_baseline && (
                <div className="expl-part__meta mono">
                  Window: {wy.counterfactual_baseline.window_s}s · p99 rate: {wy.counterfactual_baseline.rate_p99_mps} msg/s ·
                  Allowed topics: {(wy.counterfactual_baseline.allowed_topics || []).join(", ")}
                  {wy.suricata_sids && wy.suricata_sids.length > 0 && ` · SIDs: [${wy.suricata_sids.join(", ")}]`}
                </div>
              )}
            </div>

            <div className="expl-part">
              <div className="expl-part__head">
                <span className="expl-part__num">03</span>
                <span className="expl-part__title">Containment Options with Impact Previews</span>
              </div>
              <ul className="expl-options">
                {opts.map((o) => (
                  <li key={o.level} className="expl-option-row">
                    <span className="mono" style={{ fontWeight: 600, minWidth: 158 }}>{o.level_name}</span>
                    <span className={`badge ${o.within_criticality_cap ? "badge--green" : "badge--amber"}`}>
                      {o.within_criticality_cap ? "Within Cap" : "Above Cap"}
                    </span>
                    <span className="mono" style={{ color: "var(--text-secondary)" }}>
                      norm_blk={o.normal_messages_blocked} · abn_blk={o.abnormal_messages_blocked} ({Number(o.suppression_pct || 0).toFixed(1)}%) ·
                      HB={o.heartbeat_preserved ? "ok" : "blk"} · CMD={o.command_preserved ? "ok" : "blk"}
                    </span>
                  </li>
                ))}
              </ul>
            </div>

            <div className="expl-part">
              <div className="expl-part__head">
                <span className="expl-part__num">04</span>
                <span className="expl-part__title">Recommended / Automatic Action Within Device Cap</span>
                <span className="badge badge--blue mono">{rec?.chosen_level}</span>
              </div>
              <p className="expl-part__body">{rec?.summary}</p>
              <div className="expl-part__meta mono">Reason: {rec?.selection_reason}</div>
            </div>
          </div>
        )}
      </section>

      {/* Right: Posture Advisor */}
      <section className="panel" aria-label="Posture Advisor">
        <div className="panel__header">
          <div>
            <h2 className="panel__title">Posture Advisor — Out-of-Band Hardening</h2>
            <p className="panel__subtitle">
              Network &amp; broker controls the inline sensor cannot enforce, via <code>/api/posture</code>.
            </p>
          </div>
          <span className="badge">{postureItems.length} controls</span>
        </div>

        {limitations.length > 0 && (
          <div className="posture-limit-banner">
            <strong>Recorded Sensor Limitation:</strong> {limitations[0]}
          </div>
        )}

        <div className="posture-list">
          {postureItems.map((item) => (
            <div key={item.id} className="posture-card">
              <div className="posture-card__head">
                <span className="posture-card__title">{item.title}</span>
                <span className="badge mono">Out-of-Band</span>
              </div>
              <div className="posture-card__action">{item.action}</div>
              <div className="posture-card__prevent">{item.what_this_prevents}</div>
              {item.visibility_tradeoff && (
                <div className="posture-tradeoff">
                  <div>{item.visibility_tradeoff}</div>
                  {item.limitation_recorded && (
                    <div className="posture-tradeoff__sub">{item.limitation_recorded}</div>
                  )}
                </div>
              )}
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
