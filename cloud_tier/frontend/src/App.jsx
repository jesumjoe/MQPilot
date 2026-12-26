import { useState, useEffect, useRef, useCallback } from "react";
import TopBar from "./components/TopBar";
import OverviewTopologyWorkspace from "./components/OverviewTopologyWorkspace";
import DevicesLabWorkspace from "./components/DevicesLabWorkspace";
import ThreatXaiWorkspace from "./components/ThreatXaiWorkspace";
import EvaluationLabWorkspace from "./components/EvaluationLabWorkspace";

const POLL_MS = 5000;

export default function App() {
  const [activeTab, setActiveTab]       = useState("overview");
  const [adminToken, setAdminToken]     = useState(""); // In-memory only — never localStorage
  const [devices, setDevices]           = useState([]);
  const [alerts, setAlerts]             = useState([]);
  const [campaigns, setCampaigns]       = useState([]);
  const [auditEntries, setAuditEntries] = useState([]);
  const [topology, setTopology]         = useState(null);
  const [selectedId, setSelectedId]     = useState(null);
  const [connected, setConnected]       = useState(false);
  const [lastUpdated, setLastUpdated]   = useState(null);
  const historyRef = useRef({});

  const fetchData = useCallback(async () => {
    try {
      const [dRes, aRes, cRes, audRes, topoRes] = await Promise.all([
        fetch("/api/devices"),
        fetch("/api/alerts"),
        fetch("/api/campaigns"),
        fetch("/api/containment/audit"),
        fetch("/api/topology"),
      ]);
      const devData   = await dRes.json();
      const alertData = await aRes.json();
      const campData  = cRes.ok ? await cRes.json() : [];
      const audData   = audRes.ok ? await audRes.json() : [];
      const topoData  = topoRes.ok ? await topoRes.json() : null;

      devData.forEach((d) => {
        const h = historyRef.current;
        if (!h[d.id]) h[d.id] = Array(20).fill(d.metrics.packet_rate);
        else h[d.id] = [...h[d.id].slice(-19), d.metrics.packet_rate];
      });

      setDevices(devData);
      setAlerts(alertData);
      setCampaigns(campData);
      setAuditEntries(Array.isArray(audData) ? audData : []);
      setTopology(topoData);
      setSelectedId((prev) => prev || (devData[0] ? devData[0].id : null));
      setConnected(true);
      setLastUpdated(new Date());
    } catch {
      setConnected(false);
    }
  }, []);

  useEffect(() => {
    fetchData();
    const id = setInterval(fetchData, POLL_MS);
    return () => clearInterval(id);
  }, [fetchData]);

  const devicesWithHistory = devices.map((d) => ({
    ...d,
    packetHistory: historyRef.current[d.id] || [],
  }));

  return (
    <div className="app">
      <TopBar
        connected={connected}
        lastUpdated={lastUpdated}
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        adminToken={adminToken}
        onSetAdminToken={setAdminToken}
      />
      <main className="main-content">
        {campaigns.length > 0 && (
          <div className="campaign-banner" role="alert">
            <strong>CAMPAIGN ACTIVE ({campaigns.length})</strong>
            <span className="mono">{campaigns[0].classification}</span>
            <span>Affected: {(campaigns[0].affected_devices || []).join(", ")}</span>
          </div>
        )}

        {activeTab === "overview" && (
          <OverviewTopologyWorkspace devices={devicesWithHistory} topology={topology} />
        )}

        {activeTab === "devices" && (
          <DevicesLabWorkspace
            devices={devicesWithHistory}
            selectedId={selectedId}
            onSelect={setSelectedId}
            auditEntries={auditEntries}
            adminToken={adminToken}
            onRefresh={fetchData}
          />
        )}

        {activeTab === "xai" && (
          <ThreatXaiWorkspace
            devices={devicesWithHistory}
            selectedId={selectedId}
            onSelect={setSelectedId}
            alerts={alerts}
            lastUpdated={lastUpdated}
          />
        )}

        {activeTab === "eval" && <EvaluationLabWorkspace />}
      </main>
    </div>
  );
}
