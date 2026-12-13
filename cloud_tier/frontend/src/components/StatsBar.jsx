const STATE_DOT = {
  Normal:     "#8b949e",
  Observed:   "#58a6ff",
  Suspicious: "#d29922",
  Contained:  "#d29922",
  Critical:   "#f85149",
};

export default function StatsBar({ devices }) {
  const counts = { Normal: 0, Observed: 0, Suspicious: 0, Contained: 0, Critical: 0 };
  let activeContainment = 0;

  devices.forEach((d) => {
    if (counts[d.state] !== undefined) counts[d.state]++;
    if (d.containment_level && d.containment_level !== "L0_OBSERVE") activeContainment++;
  });

  const items = [
    { label: "Devices",    count: devices.length,   color: "#6e7681" },
    { label: "Normal",     count: counts.Normal,     color: STATE_DOT.Normal },
    { label: "Observed",   count: counts.Observed,   color: STATE_DOT.Observed },
    { label: "Suspicious", count: counts.Suspicious, color: STATE_DOT.Suspicious },
    { label: "Contained",  count: counts.Contained,  color: STATE_DOT.Contained },
    { label: "Critical",   count: counts.Critical,   color: STATE_DOT.Critical },
  ];

  return (
    <div className="stats-bar" role="region" aria-label="Fleet status summary">
      {items.map((item) => (
        <div className="stat-item" key={item.label}>
          <span className="stat-item__dot" style={{ background: item.color }} />
          <span className="stat-item__label">{item.label}</span>
          <span className="stat-item__count">{item.count}</span>
        </div>
      ))}
      <div className="stat-divider" aria-hidden="true" />
      <div className="stat-item">
        <span className="stat-item__dot" style={{ background: activeContainment > 0 ? "#d29922" : "#6e7681" }} />
        <span className="stat-item__label">Active Containment</span>
        <span className="stat-item__count">{activeContainment}</span>
      </div>
    </div>
  );
}
