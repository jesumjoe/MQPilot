const STATE_BAR_COLOR = {
  Normal:     "#8b949e",
  Observed:   "#58a6ff",
  Suspicious: "#d29922",
  Contained:  "#d29922",
  Critical:   "#f85149",
};

function DeviceIcon({ topic = "" }) {
  const props = { width: 15, height: 15, viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", strokeWidth: 1.75, strokeLinecap: "round", strokeLinejoin: "round" };
  if (topic.includes("temp")) {
    return <svg {...props}><path d="M14 14.76V3.5a2.5 2.5 0 0 0-5 0v11.26a4.5 4.5 0 1 0 5 0z" /></svg>;
  }
  if (topic.includes("humid")) {
    return <svg {...props}><path d="M12 2.69l5.66 5.66a8 8 0 1 1-11.31 0z" /></svg>;
  }
  if (topic.includes("camera")) {
    return <svg {...props}><path d="M23 19a2 2 0 0 1-2 2H3a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4l2-3h6l2 3h4a2 2 0 0 1 2 2z" /><circle cx="12" cy="13" r="4" /></svg>;
  }
  if (topic.includes("plug") || topic.includes("switch")) {
    return <svg {...props}><path d="M12 2v6" /><path d="M5 10h14" /><path d="M7 10v4a5 5 0 0 0 10 0v-4" /><path d="M12 19v3" /></svg>;
  }
  if (topic.includes("door") || topic.includes("status")) {
    return <svg {...props}><rect x="5" y="2" width="14" height="20" rx="2" /><circle cx="15" cy="12" r="1" /></svg>;
  }
  return <svg {...props}><rect x="4" y="4" width="16" height="16" rx="2" /><path d="M9 9h6v6H9z" /></svg>;
}

export default function DeviceCard({ device, selected = false, onSelect }) {
  const {
    id,
    name,
    ip,
    topic = "",
    state = "Normal",
    trust_score = 100,
    metrics = { packet_rate: 0, anomaly_score: 0, last_seen: 0 },
    criticality_class = "C1",
    max_auto_level = 2,
    containment_level = "L0_OBSERVE",
    cap_applied = false,
    admin_locked = false,
    evidence_tier = null,
  } = device;

  const barColor = STATE_BAR_COLOR[state] || "#8b949e";
  const levelShort = containment_level.replace("_", " ");

  let statusFlag = null;
  if (admin_locked) {
    statusFlag = <span className="badge badge--red">ADMIN LOCKED</span>;
  } else if (cap_applied) {
    statusFlag = <span className="badge badge--amber">CAP BOUNDED</span>;
  } else if (evidence_tier && evidence_tier !== "E0") {
    statusFlag = <span className="badge badge--blue">{evidence_tier}</span>;
  }

  return (
    <div
      className={`device-card ${selected ? "device-card--selected" : ""}`}
      data-state={state}
      role="button"
      tabIndex={0}
      aria-pressed={selected}
      onClick={() => onSelect && onSelect(id)}
      onKeyDown={(e) => {
        if ((e.key === "Enter" || e.key === " ") && onSelect) {
          e.preventDefault();
          onSelect(id);
        }
      }}
    >
      <div className="device-card__top">
        <div className="device-card__ident">
          <span className="device-card__icon" aria-hidden="true">
            <DeviceIcon topic={topic} />
          </span>
          <div style={{ minWidth: 0 }}>
            <div className="device-card__name" title={name}>{name}</div>
            <div className="device-card__ip">{ip}</div>
          </div>
        </div>
        <span className="device-card__cap">{criticality_class} · Cap L{max_auto_level}</span>
      </div>

      <div className="trust-row">
        <div className="trust-row__head">
          <span className="trust-row__label">Trust · {state}</span>
          <span className="trust-row__score">{trust_score}/100</span>
        </div>
        <div className="trust-bar" role="progressbar" aria-valuenow={trust_score} aria-valuemin={0} aria-valuemax={100}>
          <div className="trust-bar__fill" style={{ width: `${Math.max(0, Math.min(100, trust_score))}%`, background: barColor }} />
        </div>
      </div>

      <div className="device-card__sub">
        <span>{metrics.packet_rate} pkt/s</span>
        <span>anom {(metrics.anomaly_score * 100).toFixed(0)}%</span>
      </div>

      <div className="device-card__meta">
        <span className="device-card__level" title={containment_level}>{levelShort}</span>
        {statusFlag}
      </div>
    </div>
  );
}
