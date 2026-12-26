import { useState, useEffect, useCallback } from "react";
import DeviceGrid from "./DeviceGrid";
import ImpactPreviewPanel from "./ImpactPreviewPanel";
import AuditTimeline from "./AuditTimeline";

const ALLOWLISTED_SCENARIOS = [
  "atk-01-publish-flood",
  "atk-04-c2-beacon",
  "atk-05-slow-rate-drift",
  "atk-06-cross-profile-mimicry",
  "atk-07-hidden-in-volume",
  "atk-09-canary-access",
  "atk-10-qos-retain-abuse",
  "atk-11-threshold-hugging",
  "atk-12-coordinated-botnet",
  "atk-13-cross-topic-lateral",
];

export default function DevicesLabWorkspace({
  devices,
  selectedId,
  onSelect,
  auditEntries,
  adminToken,
  onRefresh,
}) {
  const [simStatus, setSimStatus] = useState(null);
  const [containMsg, setContainMsg] = useState(null);
  const [simMsg, setSimMsg] = useState(null);
  const [scenarioId, setScenarioId] = useState("atk-07-hidden-in-volume");
  const [seed, setSeed] = useState("9201");
  const [duration, setDuration] = useState("75");
  const [timeScale, setTimeScale] = useState("10");

  const isUnlocked = Boolean(adminToken);
  const selectedDevice = devices.find((d) => d.id === selectedId) || devices[0] || null;

  const fetchSimStatus = useCallback(async () => {
    // Never call /api/sim/status while locked to avoid 401 console spam.
    if (!adminToken) {
      setSimStatus(null);
      return;
    }
    try {
      const res = await fetch("/api/sim/status", {
        headers: { "X-Admin-Token": adminToken },
      });
      if (!res.ok) {
        setSimStatus({ error: `HTTP ${res.status}` });
        return;
      }
      setSimStatus(await res.json());
    } catch {
      setSimStatus({ error: "sim_controller unreachable" });
    }
  }, [adminToken]);

  useEffect(() => {
    if (!isUnlocked) {
      setSimStatus(null);
      return undefined;
    }
    fetchSimStatus();
    const id = setInterval(fetchSimStatus, 8000);
    return () => clearInterval(id);
  }, [isUnlocked, fetchSimStatus]);

  const handleContainment = async (level) => {
    if (!selectedDevice || !adminToken) return;
    setContainMsg(null);
    try {
      const res = await fetch(`/api/devices/${selectedDevice.id}/containment`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Admin-Token": adminToken },
        body: JSON.stringify({ target_level: level }),
      });
      const data = await res.json();
      setContainMsg({ ok: res.ok, text: data.message || data.error || `HTTP ${res.status}` });
      onRefresh();
    } catch (e) {
      setContainMsg({ ok: false, text: String(e) });
    }
  };

  const handleRelease = async () => {
    if (!selectedDevice || !adminToken) return;
    setContainMsg(null);
    try {
      const res = await fetch(`/api/devices/${selectedDevice.id}/release`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Admin-Token": adminToken },
        body: JSON.stringify({ new_state: "Normal" }),
      });
      const data = await res.json();
      setContainMsg({ ok: res.ok, text: data.message || data.error || `HTTP ${res.status}` });
      onRefresh();
    } catch (e) {
      setContainMsg({ ok: false, text: String(e) });
    }
  };

  const handleSimLifecycle = async (action) => {
    if (!selectedDevice || !adminToken) return;
    setSimMsg(null);
    try {
      const res = await fetch(`/api/sim/devices/${selectedDevice.id}/lifecycle`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Admin-Token": adminToken },
        body: JSON.stringify({ action }),
      });
      const data = await res.json();
      setSimMsg({
        ok: res.ok,
        text: res.ok
          ? `Simulator ${selectedDevice.id}: '${action}' applied (NOT network containment)`
          : data.error || `HTTP ${res.status}`,
      });
      fetchSimStatus();
    } catch (e) {
      setSimMsg({ ok: false, text: String(e) });
    }
  };

  const handleSimScenario = async (e) => {
    e.preventDefault();
    if (!selectedDevice || !adminToken) return;
    setSimMsg(null);
    try {
      const res = await fetch(`/api/sim/devices/${selectedDevice.id}/scenario`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Admin-Token": adminToken },
        body: JSON.stringify({
          scenario_id: scenarioId,
          seed: Number(seed),
          duration: Number(duration),
          time_scale: Number(timeScale),
        }),
      });
      const data = await res.json();
      setSimMsg({
        ok: res.ok,
        text: res.ok
          ? `Launched ${scenarioId} on ${selectedDevice.id} (dev seed ${seed})`
          : data.error || `HTTP ${res.status}`,
      });
      fetchSimStatus();
    } catch (err) {
      setSimMsg({ ok: false, text: String(err) });
    }
  };

  const simEntry =
    simStatus && Array.isArray(simStatus.devices) && selectedDevice
      ? simStatus.devices.find((x) => x.device_id === selectedDevice.id)
      : null;

  return (
    <div className="workspace-stack">
      <section aria-label="Device Fleet">
        <div className="section-label">
          Device Fleet ({devices.length}) — Select a device for Security Containment or Simulation Lab
        </div>
        <DeviceGrid devices={devices} selectedId={selectedId} onSelect={onSelect} />
      </section>

      <ImpactPreviewPanel devices={devices} selectedId={selectedId} onSelect={onSelect} />

      {/* Two Visually & Functionally Separated Control Planes */}
      <div className="control-planes-grid">
        {/* Plane A: Security Containment Controls */}
        <section className="panel panel--security" aria-label="Security Containment Controls">
          <div className="panel__head">
            <div>
              <span className="flat-badge flat-badge--blue">SECURITY CONTAINMENT PLANE</span>
              <h3 className="panel__title" style={{ marginTop: "6px" }}>
                Network Containment Controls · {selectedDevice ? selectedDevice.id : "—"}
              </h3>
              <p className="panel__sub">
                Enforces inline iptables / Suricata rules via <code className="mono">CommandChannelReceiver</code> (respects C1/C2/C3 caps unless admin token overrides).
              </p>
            </div>
          </div>

          {!isUnlocked ? (
            <div className="lock-banner">
              Read-only mode active. Click <strong>Operator Unlock</strong> in the top bar to issue containment or release actions.
            </div>
          ) : (
            <div className="ctrl-body">
              <div className="ctrl-meta mono">
                Class: <strong>{selectedDevice?.criticality_class}</strong> · Cap:{" "}
                <strong>L{selectedDevice?.max_auto_level}</strong> · Active:{" "}
                <strong>{selectedDevice?.containment_level}</strong> · Lock:{" "}
                <strong>{selectedDevice?.admin_locked ? "ADMIN LOCKED" : "AUTO"}</strong>
              </div>
              <div className="btn-row">
                {[0, 1, 2, 3, 4].map((lvl) => (
                  <button
                    key={lvl}
                    type="button"
                    className={`btn-action ${lvl > (selectedDevice?.max_auto_level ?? 4) ? "btn-action--danger" : ""}`}
                    onClick={() => handleContainment(lvl)}
                  >
                    Apply L{lvl}
                  </button>
                ))}
                <button type="button" className="btn-action btn-action--green" onClick={handleRelease}>
                  Release to Normal
                </button>
              </div>
              {containMsg && (
                <div className={`action-feedback ${containMsg.ok ? "action-feedback--ok" : "action-feedback--err"}`}>
                  {containMsg.text}
                </div>
              )}
            </div>
          )}
        </section>

        {/* Plane B: Simulation Control Plane */}
        <section className="panel panel--sim" aria-label="Simulation Control Plane">
          <div className="panel__head">
            <div>
              <span className="flat-badge flat-badge--amber">
                SIMULATION CONTROL PLANE — NOT NETWORK CONTAINMENT
              </span>
              <h3 className="panel__title" style={{ marginTop: "6px" }}>
                Simulator Lifecycle &amp; Dev Scenario Lab · {selectedDevice ? selectedDevice.id : "—"}
              </h3>
              <p className="panel__sub">
                Routes strictly through <code className="mono">/api/sim/*</code> → authenticated <code className="mono">sim_controller</code> (<code className="mono">sim_control_audit.jsonl</code>).
              </p>
            </div>
          </div>

          {!isUnlocked ? (
            <div className="lock-banner lock-banner--amber">
              Unlock Operator Mode to view &amp; control simulators (zero unauthenticated polling of <code className="mono">/api/sim/status</code>).
            </div>
          ) : (
            <div className="ctrl-body">
              <div className="ctrl-meta mono">
                Container:{" "}
                <strong>{simEntry ? `${simEntry.container_name} (${simEntry.status})` : simStatus?.error || "loading…"}</strong>
                {simEntry?.ip ? ` · IP: ${simEntry.ip}` : ""}
              </div>

              <div className="btn-row">
                {["start", "stop", "restart", "pause", "unpause", "reset"].map((act) => (
                  <button key={act} type="button" className="btn-action" onClick={() => handleSimLifecycle(act)}>
                    {act}
                  </button>
                ))}
              </div>

              <form className="scenario-form" onSubmit={handleSimScenario}>
                <select className="ctrl-input" value={scenarioId} onChange={(e) => setScenarioId(e.target.value)}>
                  {ALLOWLISTED_SCENARIOS.map((sid) => (
                    <option key={sid} value={sid}>{sid}</option>
                  ))}
                </select>
                <input
                  type="number"
                  className="ctrl-input ctrl-input--sm"
                  min={9000}
                  max={9999}
                  value={seed}
                  onChange={(e) => setSeed(e.target.value)}
                  title="Dev-only seed (9000-9999)"
                />
                <input
                  type="number"
                  className="ctrl-input ctrl-input--sm"
                  min={10}
                  max={600}
                  value={duration}
                  onChange={(e) => setDuration(e.target.value)}
                  title="Sim duration (s)"
                />
                <input
                  type="number"
                  className="ctrl-input ctrl-input--sm"
                  min={1}
                  max={10}
                  step="0.5"
                  value={timeScale}
                  onChange={(e) => setTimeScale(e.target.value)}
                  title="Time scale (1-10)"
                />
                <button type="submit" className="btn-action btn-action--amber">
                  Launch Dev Scenario
                </button>
              </form>

              {simMsg && (
                <div className={`action-feedback ${simMsg.ok ? "action-feedback--ok" : "action-feedback--err"}`}>
                  {simMsg.text}
                </div>
              )}
            </div>
          )}
        </section>
      </div>

      <AuditTimeline entries={auditEntries} />
    </div>
  );
}
