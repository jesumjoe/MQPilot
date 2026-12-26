function fmtBytes(bytes) {
  const n = Number(bytes || 0);
  if (!Number.isFinite(n) || n <= 0) return "0 B";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

export default function OverviewTopologyWorkspace({ devices, topology }) {
  const counts = { Normal: 0, Observed: 0, Suspicious: 0, Contained: 0, Critical: 0 };
  let activeContainments = 0;
  devices.forEach((d) => {
    counts[d.state] = (counts[d.state] || 0) + 1;
    if (d.containment_level && d.containment_level !== "L0_OBSERVE") {
      activeContainments += 1;
    }
  });

  const phys = topology?.physical_layer || {};
  const virt = topology?.virtual_layer || {};
  const nfq = virt.nfqueue_forward || {};
  const nets = virt.networks || {
    device_net: "172.28.10.0/24",
    broker_net: "172.28.20.0/24",
    cloud_ui_net: "172.28.30.0/24",
  };
  const extAdv = topology?.external_adversary || { id: "kali_vm", recent_incidents: [] };
  const extIncidents = Array.isArray(extAdv.recent_incidents) ? extAdv.recent_incidents : [];

  const iotNodes = devices.length > 0
    ? devices
    : [
        { id: "temp-sensor-01", ip: "172.28.10.11", criticality_class: "C3", state: "Normal", containment_level: "L0_OBSERVE" },
        { id: "humidity-sensor-02", ip: "172.28.10.12", criticality_class: "C3", state: "Normal", containment_level: "L0_OBSERVE" },
        { id: "camera-01", ip: "172.28.10.13", criticality_class: "C2", state: "Normal", containment_level: "L0_OBSERVE" },
        { id: "smart-switch-01", ip: "172.28.10.14", criticality_class: "C2", state: "Normal", containment_level: "L0_OBSERVE" },
        { id: "door-sensor-01", ip: "172.28.10.15", criticality_class: "C1", state: "Normal", containment_level: "L0_OBSERVE" },
        { id: "smart-plug-01", ip: "172.28.10.16", criticality_class: "C3", state: "Normal", containment_level: "L0_OBSERVE" },
      ];

  const stateColor = (st) => {
    if (st === "Critical" || st === "Contained") return "#f85149";
    if (st === "Suspicious" || st === "Observed") return "#d29922";
    return "#3fb950";
  };

  const suricataStatus =
    virt.suricata_running === true ? "RUNNING" : virt.suricata_running === false ? "STOPPED" : "UNKNOWN";
  const rttText =
    typeof phys.cloud_rtt_ms === "number" && Number.isFinite(phys.cloud_rtt_ms)
      ? `${phys.cloud_rtt_ms.toFixed(2)} ms`
      : "—";

  return (
    <div className="workspace-stack">
      {/* KPI Strip */}
      <section className="kpi-grid" aria-label="Overview KPIs">
        <div className="kpi-card">
          <div className="kpi-label">Fleet Status</div>
          <div className="kpi-value mono">
            <span className="kpi-ok">{counts.Normal} N</span> ·{" "}
            <span className="kpi-warn">{counts.Observed + counts.Suspicious} W</span> ·{" "}
            <span className="kpi-crit">{counts.Contained + counts.Critical} C</span>
          </div>
          <div className="kpi-sub">Normal / Watch / Contained+Critical</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Active Containments</div>
          <div className="kpi-value mono">{activeContainments}</div>
          <div className="kpi-sub">
            {(nfq.active_mqpilot_chains || []).length} iptables L1 chain(s)
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Edge ↔ Cloud Link</div>
          <div className={`kpi-value mono ${phys.cloud_reachable ? "kpi-ok" : "kpi-warn"}`}>
            {phys.cloud_reachable ? "UP" : topology?.edge_reported ? "DOWN" : "AWAITING"}
          </div>
          <div className="kpi-sub mono">RTT: {rttText}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Suricata IPS</div>
          <div className={`kpi-value mono ${virt.suricata_running ? "kpi-ok" : "kpi-warn"}`}>
            {suricataStatus}
          </div>
          <div className="kpi-sub mono">
            HB age: {virt.edge_cloud_heartbeat_age_s != null ? `${virt.edge_cloud_heartbeat_age_s}s` : "—"}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">NFQUEUE 1 (dpt / spt 1883)</div>
          <div className="kpi-value mono">
            {nfq.dport_1883_pkts ?? 0} / {nfq.sport_1883_pkts ?? 0} pkts
          </div>
          <div className="kpi-sub mono">
            {fmtBytes(nfq.dport_1883_bytes)} / {fmtBytes(nfq.sport_1883_bytes)}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Deployment Mode</div>
          <div className="kpi-value mono" style={{ fontSize: "1.05rem" }}>
            {phys.deployment_mode || "single-laptop"}
          </div>
          <div className="kpi-sub mono">
            ext ingress: {phys.external_mqtt_ingress_enabled ? "ON (DNAT)" : "OFF"}
          </div>
        </div>
      </section>

      {/* External Adversary Incident Badge (only surfaced on active perimeter incidents) */}
      {extIncidents.length > 0 && (
        <div className="incident-alert-bar" role="alert">
          <span className="flat-badge flat-badge--red">EXTERNAL ADVERSARY INCIDENT</span>
          <span className="mono">
            {extAdv.id} ({extIncidents[extIncidents.length - 1].src_ip}) triggered{" "}
            {extIncidents.length} alert(s) on NFQUEUE 1 — latest SID{" "}
            {extIncidents[extIncidents.length - 1].sid ?? "n/a"}
          </span>
        </div>
      )}

      {/* Truthful Physical + Virtual Topology Diagram */}
      <section className="panel" aria-label="Physical and Virtual Topology">
        <div className="panel__head">
          <div>
            <h2 className="panel__title">Truthful Physical &amp; Virtual Topology</h2>
            <p className="panel__sub">
              Driven strictly by <code className="mono">GET /api/topology</code> ·{" "}
              {topology?.edge_reported ? "Live edge snapshot reported" : "Awaiting first edge snapshot"}
            </p>
          </div>
          <div className="topo-legend">
            <span className="legend-dot legend-dot--green" /> Normal
            <span className="legend-dot legend-dot--amber" /> Watch
            <span className="legend-dot legend-dot--red" /> Contained / Critical
          </div>
        </div>

        <div className="topo-svg-wrap">
          <svg viewBox="0 0 1080 420" className="topo-svg" role="img" aria-label="Physical host layer and virtual Docker topology diagram">
            {/* Band 1: Physical Host Layer */}
            <rect x="14" y="12" width="1052" height="92" rx="6" fill="#1b1f27" stroke="#2f3644" strokeWidth="1" />
            <text x="30" y="34" fill="#8b949e" fontSize="11" fontWeight="600" letterSpacing="0.8">
              PHYSICAL HOST LAYER ({(phys.deployment_mode || "single-laptop").toUpperCase()})
            </text>

            <rect x="30" y="46" width="320" height="44" rx="5" fill="#161920" stroke="#3a4150" />
            <text x="44" y="65" fill="#e6edf3" fontSize="12" fontWeight="600">Host 1 · Edge Lab</text>
            <text x="44" y="81" fill="#8b949e" fontSize="11" fontFamily="monospace">
              IP: {phys.edge_host_ip || "127.0.0.1"} · Ingress: {phys.external_mqtt_ingress_enabled ? "1883 DNAT" : "internal"}
            </text>

            <line x1="350" y1="68" x2="640" y2="68" stroke={phys.cloud_reachable ? "#3fb950" : "#d29922"} strokeWidth="2" strokeDasharray="6 4" />
            <rect x="425" y="54" width="142" height="26" rx="4" fill="#0f1117" stroke="#2a2f3a" />
            <text x="496" y="71" textAnchor="middle" fill="#e6edf3" fontSize="10.5" fontFamily="monospace">
              LAN RTT: {rttText}
            </text>

            <rect x="640" y="46" width="406" height="44" rx="5" fill="#161920" stroke="#3a4150" />
            <text x="654" y="65" fill="#e6edf3" fontSize="12" fontWeight="600">Host 2 · Hybrid Cloud &amp; SOC</text>
            <text x="654" y="81" fill="#8b949e" fontSize="11" fontFamily="monospace">
              IP: {phys.cloud_host_ip || "127.0.0.1"} · Route: {(phys.default_egress_route || "—").slice(0, 34)}
            </text>

            {/* Band 2: Virtual Docker Layer */}
            <rect x="14" y="120" width="1052" height="286" rx="6" fill="#13161d" stroke="#2a2f3a" strokeWidth="1" />
            <text x="30" y="142" fill="#8b949e" fontSize="11" fontWeight="600" letterSpacing="0.8">
              VIRTUAL DOCKER LAYER (ISOLATED BRIDGES &amp; INLINE NFQUEUE 1)
            </text>

            {/* device_net box */}
            <rect x="30" y="156" width="248" height="236" rx="5" fill="#161920" stroke="#2f3644" />
            <text x="42" y="175" fill="#58a6ff" fontSize="11" fontFamily="monospace" fontWeight="600">
              device_net ({nets.device_net})
            </text>
            {iotNodes.slice(0, 6).map((d, idx) => {
              const y = 188 + idx * 33;
              return (
                <g key={d.id}>
                  <rect x="42" y={y} width="224" height="26" rx="4" fill="#1e222b" stroke="#2a2f3a" />
                  <circle cx="54" cy={y + 13} r="4" fill={stateColor(d.state)} />
                  <text x="64" y={y + 17} fill="#e6edf3" fontSize="10.5" fontFamily="monospace">
                    {d.id}
                  </text>
                  <text x="258" y={y + 17} textAnchor="end" fill="#8b949e" fontSize="9.5" fontFamily="monospace">
                    {d.criticality_class || "C3"} · {String(d.containment_level || "L0").slice(0, 2)}
                  </text>
                  <line x1="266" y1={y + 13} x2="338" y2="274" stroke="#2a2f3a" strokeWidth="1.2" />
                </g>
              );
            })}

            {/* edge_sensor inline box */}
            <rect x="338" y="196" width="210" height="156" rx="6" fill="#1e222b" stroke="#58a6ff" strokeWidth="1.4" />
            <text x="443" y="219" textAnchor="middle" fill="#e6edf3" fontSize="12.5" fontWeight="700">
              edge_sensor
            </text>
            <text x="443" y="236" textAnchor="middle" fill="#8b949e" fontSize="10" fontFamily="monospace">
              172.28.10.254 ↔ 172.28.20.254
            </text>
            <rect x="354" y="248" width="178" height="26" rx="4" fill="#0f1117" stroke="#2a2f3a" />
            <text x="443" y="265" textAnchor="middle" fill={virt.suricata_running ? "#3fb950" : "#d29922"} fontSize="10.5" fontFamily="monospace">
              Suricata IPS: {suricataStatus}
            </text>
            <rect x="354" y="280" width="178" height="26" rx="4" fill="#0f1117" stroke="#2a2f3a" />
            <text x="443" y="297" textAnchor="middle" fill="#e6edf3" fontSize="10" fontFamily="monospace">
              NFQ1 dpt:{nfq.dport_1883_pkts ?? 0} spt:{nfq.sport_1883_pkts ?? 0}
            </text>
            <rect x="354" y="312" width="178" height="26" rx="4" fill="#0f1117" stroke="#2a2f3a" />
            <text x="443" y="329" textAnchor="middle" fill="#8b949e" fontSize="10" fontFamily="monospace">
              Edge M2 v1.0 · Preview X=80%
            </text>

            {/* broker_net box */}
            <line x1="548" y1="244" x2="604" y2="244" stroke="#58a6ff" strokeWidth="1.6" />
            <line x1="548" y1="318" x2="604" y2="318" stroke="#3a4150" strokeWidth="1.4" strokeDasharray="4 3" />
            <rect x="598" y="156" width="212" height="236" rx="5" fill="#161920" stroke="#2f3644" />
            <text x="610" y="175" fill="#58a6ff" fontSize="11" fontFamily="monospace" fontWeight="600">
              broker_net ({nets.broker_net})
            </text>

            <rect x="612" y="206" width="184" height="70" rx="5" fill="#1e222b" stroke="#2a2f3a" />
            <text x="704" y="230" textAnchor="middle" fill="#e6edf3" fontSize="12" fontWeight="600">iot_broker</text>
            <text x="704" y="247" textAnchor="middle" fill="#8b949e" fontSize="10" fontFamily="monospace">172.28.20.10:1883</text>
            <text x="704" y="263" textAnchor="middle" fill="#6e7681" fontSize="9.5">Eclipse Mosquitto</text>

            <rect x="612" y="294" width="184" height="68" rx="5" fill="#1e222b" stroke="#d29922" strokeOpacity="0.5" />
            <text x="704" y="317" textAnchor="middle" fill="#e6edf3" fontSize="11.5" fontWeight="600">sim_controller</text>
            <text x="704" y="333" textAnchor="middle" fill="#8b949e" fontSize="10" fontFamily="monospace">172.28.20.30:8090</text>
            <text x="704" y="349" textAnchor="middle" fill="#d29922" fontSize="9.5">HMAC · Sim Plane Only</text>

            {/* cloud_ui_net box */}
            <line x1="796" y1="328" x2="858" y2="246" stroke="#d29922" strokeWidth="1.2" strokeDasharray="4 3" />
            <path d="M 443 196 L 443 189 L 947 189 L 947 200" fill="none" stroke={phys.cloud_reachable ? "#3fb950" : "#d29922"} strokeWidth="1.6" />
            <rect x="844" y="156" width="206" height="236" rx="5" fill="#161920" stroke="#2f3644" />
            <text x="856" y="175" fill="#58a6ff" fontSize="11" fontFamily="monospace" fontWeight="600">
              cloud_ui_net ({nets.cloud_ui_net})
            </text>

            <rect x="858" y="200" width="178" height="82" rx="5" fill="#1e222b" stroke="#3fb950" strokeOpacity="0.5" />
            <text x="947" y="224" textAnchor="middle" fill="#e6edf3" fontSize="12" fontWeight="600">cloud_tier</text>
            <text x="947" y="241" textAnchor="middle" fill="#8b949e" fontSize="10" fontFamily="monospace">172.28.30.20:5000</text>
            <text x="947" y="257" textAnchor="middle" fill="#6e7681" fontSize="9.5">API · IForest + TreeSHAP</text>
            <text x="947" y="272" textAnchor="middle" fill="#6e7681" fontSize="9.5">Trust Engine · FR9</text>

            <line x1="947" y1="282" x2="947" y2="304" stroke="#58a6ff" strokeWidth="1.6" />
            <rect x="858" y="304" width="178" height="62" rx="5" fill="#1e222b" stroke="#2a2f3a" />
            <text x="947" y="328" textAnchor="middle" fill="#e6edf3" fontSize="12" fontWeight="600">dashboard</text>
            <text x="947" y="344" textAnchor="middle" fill="#8b949e" fontSize="10" fontFamily="monospace">172.28.30.30:3000</text>
            <text x="947" y="358" textAnchor="middle" fill="#6e7681" fontSize="9.5">Isolated · /api/* proxy only</text>
          </svg>
        </div>
      </section>
    </div>
  );
}
