import { useState, useEffect } from "react";

export default function TopBar({ connected, lastUpdated }) {
  const [time, setTime] = useState(new Date());
  useEffect(() => {
    const id = setInterval(() => setTime(new Date()), 1000);
    return () => clearInterval(id);
  }, []);

  const isDemo = typeof window !== "undefined" && window.location.search.includes("mode=demo_replay");
  const fmt = (d) =>
    d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", second: "2-digit" });

  const fmtUpdated = (d) => {
    if (!d) return "—";
    const diff = Math.floor((Date.now() - d) / 1000);
    if (diff < 5) return "just now";
    if (diff < 60) return `${diff}s ago`;
    return `${Math.floor(diff / 60)}m ago`;
  };

  return (
    <header className="topbar">
      <div className="topbar__brand">
        <div className="topbar__mark" aria-hidden="true">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
          </svg>
        </div>
        <div className="topbar__titles">
          <span className="topbar__title">MQPilot</span>
          <span className={`topbar__mode ${isDemo ? "topbar__mode--demo" : ""}`}>
            {isDemo ? "Demo Replay Mode" : "Live Edge Detection & Containment"}
          </span>
        </div>
      </div>

      <div className="topbar__right">
        <span>Synced {fmtUpdated(lastUpdated)}</span>
        <span className="topbar__clock">{fmt(time)}</span>
        <div className="conn-status">
          <span className={`conn-dot ${connected ? "" : "conn-dot--off"}`} />
          <span className={connected ? "conn-label--on" : "conn-label--off"}>
            {connected ? "API LIVE" : "OFFLINE"}
          </span>
        </div>
      </div>
    </header>
  );
}
