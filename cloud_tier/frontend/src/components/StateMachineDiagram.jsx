const STATES = [
  { id: "Normal",     color: "#8b949e", label: "Normal"     },
  { id: "Observed",   color: "#58a6ff", label: "Observed"   },
  { id: "Suspicious", color: "#d29922", label: "Suspicious" },
  { id: "Contained",  color: "#d29922", label: "Contained"  },
  { id: "Critical",   color: "#f85149", label: "Critical"   },
];

const NODE_X = [76, 206, 336, 466, 596];
const CY = 52;
const R = 24;

export default function StateMachineDiagram({ devices }) {
  const counts = {};
  devices.forEach((d) => {
    counts[d.state] = (counts[d.state] || 0) + 1;
  });

  return (
    <div className="panel">
      <div className="panel-title">Trust State Machine</div>
      <svg viewBox="0 0 672 104" className="sm-svg" role="img" aria-label="Five-state device trust machine">
        <defs>
          <marker id="sm-arrow" markerWidth="6" markerHeight="6" refX="5" refY="3" orient="auto">
            <polygon points="0 0, 6 3, 0 6" fill="#3a4150" />
          </marker>
        </defs>

        {STATES.slice(0, -1).map((s, i) => (
          <line
            key={`edge-${i}`}
            x1={NODE_X[i] + R + 2}
            y1={CY}
            x2={NODE_X[i + 1] - R - 4}
            y2={CY}
            stroke="#3a4150"
            strokeWidth={1.25}
            markerEnd="url(#sm-arrow)"
          />
        ))}

        {STATES.map((s, i) => {
          const cx = NODE_X[i];
          const count = counts[s.id] || 0;
          const active = count > 0;
          return (
            <g key={s.id}>
              <circle
                cx={cx}
                cy={CY}
                r={R}
                fill={active ? "#1e222b" : "#0f1117"}
                stroke={active ? s.color : "#2a2f3a"}
                strokeWidth={active ? 1.75 : 1}
              />
              <text
                x={cx}
                y={CY + 4}
                textAnchor="middle"
                fill={active ? "#e6edf3" : "#6e7681"}
                fontSize="12"
                fontWeight="600"
                fontFamily="JetBrains Mono, monospace"
              >
                {count}
              </text>
              <text
                x={cx}
                y={CY + R + 18}
                textAnchor="middle"
                fill={active ? "#e6edf3" : "#8b949e"}
                fontSize="11"
                fontWeight={active ? "600" : "500"}
                fontFamily="Inter, sans-serif"
              >
                {s.label}
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}
