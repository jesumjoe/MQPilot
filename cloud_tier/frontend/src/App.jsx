import { useState, useEffect, useRef } from "react";
import TopBar from "./components/TopBar";
import StatsBar from "./components/StatsBar";
import DeviceGrid from "./components/DeviceGrid";
import ImpactPreviewPanel from "./components/ImpactPreviewPanel";
import ExplanationPosturePanel from "./components/ExplanationPosturePanel";
import AuditTimeline from "./components/AuditTimeline";
import StateMachineDiagram from "./components/StateMachineDiagram";
import AlertFeed from "./components/AlertFeed";

const POLL_MS = 5000;

export default function App() {
  const [devices, setDevices]           = useState([]);
  const [alerts, setAlerts]             = useState([]);
  const [campaigns, setCampaigns]       = useState([]);
  const [auditEntries, setAuditEntries] = useState([]);
  const [selectedId, setSelectedId]     = useState(null);
  const [connected, setConnected]       = useState(false);
  const [lastUpdated, setLastUpdated]   = useState(null);
  const historyRef = useRef({});

  const fetchData = async () => {
    try {
      const [dRes, aRes, cRes, audRes] = await Promise.all([
        fetch("/api/devices"),
        fetch("/api/alerts"),
        fetch("/api/campaigns"),
        fetch("/api/containment/audit"),
      ]);
      const devData   = await dRes.json();
      const alertData = await aRes.json();
      const campData  = cRes.ok ? await cRes.json() : [];
      const audData   = audRes.ok ? await audRes.json() : [];

      devData.forEach((d) => {
        const h = historyRef.current;
        if (!h[d.id]) h[d.id] = Array(20).fill(d.metrics.packet_rate);
        else h[d.id] = [...h[d.id].slice(-19), d.metrics.packet_rate];
      });

      setDevices(devData);
      setAlerts(alertData);
      setCampaigns(campData);
      setAuditEntries(Array.isArray(audData) ? audData : []);
      setSelectedId((prev) => prev || (devData[0] ? devData[0].id : null));
      setConnected(true);
      setLastUpdated(new Date());
    } catch {
      setConnected(false);
    }
  };

  useEffect(() => {
    fetchData();
    const id = setInterval(fetchData, POLL_MS);
    return () => clearInterval(id);
  }, []);

  const devicesWithHistory = devices.map((d) => ({
    ...d,
    packetHistory: historyRef.current[d.id] || [],
  }));

  return (
    <div className="app">
      <TopBar connected={connected} lastUpdated={lastUpdated} />
      <main className="main-content">
        <StatsBar devices={devices} />
        {campaigns.length > 0 && (
          <div className="campaign-banner" role="alert">
            <strong>CAMPAIGN ACTIVE ({campaigns.length})</strong>
            <span className="mono">{campaigns[0].classification}</span>
            <span>Affected: {(campaigns[0].affected_devices || []).join(", ")}</span>
          </div>
        )}
        <section aria-label="Device Fleet">
          <div className="section-label">Device Fleet ({devices.length}) — Click a device to inspect impact preview</div>
          <DeviceGrid devices={devicesWithHistory} selectedId={selectedId} onSelect={setSelectedId} />
        </section>
        <ImpactPreviewPanel devices={devices} selectedId={selectedId} onSelect={setSelectedId} />
        <ExplanationPosturePanel selectedId={selectedId} lastUpdated={lastUpdated} />
        <AuditTimeline entries={auditEntries} />
        <div className="bottom-panel">
          <StateMachineDiagram devices={devices} />
          <AlertFeed alerts={alerts} />
        </div>
      </main>
    </div>
  );
}
