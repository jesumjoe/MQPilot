import { useState, useEffect } from "react";

const TABS = [
  { id: "overview", label: "Overview & Topology" },
  { id: "devices", label: "Devices & Sim Lab" },
  { id: "xai", label: "Threat & 3-Layer XAI" },
  { id: "eval", label: "Research & Eval Lab" },
];

export default function TopBar({
  connected,
  lastUpdated,
  activeTab,
  onSelectTab,
  adminToken,
  onSetAdminToken,
}) {
  const [time, setTime] = useState(new Date());
  const [showUnlock, setShowUnlock] = useState(false);
  const [draftToken, setDraftToken] = useState("");

  useEffect(() => {
    const id = setInterval(() => setTime(new Date()), 1000);
    return () => clearInterval(id);
  }, []);

  const isDemo = typeof window !== "undefined" && window.location.search.includes("mode=demo_replay");
  const isUnlocked = Boolean(adminToken);

  const fmt = (d) =>
    d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", second: "2-digit" });

  const fmtUpdated = (d) => {
    if (!d) return "—";
    const diff = Math.floor((Date.now() - d) / 1000);
    if (diff < 5) return "just now";
    if (diff < 60) return `${diff}s ago`;
    return `${Math.floor(diff / 60)}m ago`;
  };

  const handleUnlockSubmit = (e) => {
    e.preventDefault();
    const cleaned = draftToken.trim();
    if (!cleaned) return;
    onSetAdminToken(cleaned);
    setDraftToken("");
    setShowUnlock(false);
  };

  const handleLock = () => {
    onSetAdminToken("");
    setDraftToken("");
    setShowUnlock(false);
  };

  return (
    <header className="topbar-wrap">
      <div className="topbar">
        <div className="topbar__brand">
          <div className="topbar__mark" aria-hidden="true">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
            </svg>
          </div>
          <div className="topbar__titles">
            <span className="topbar__title">MQPilot V2</span>
            <span className={`topbar__mode ${isDemo ? "topbar__mode--demo" : ""}`}>
              {isDemo ? "Demo Replay Mode" : "Live Edge Detection & Containment"}
            </span>
          </div>
        </div>

        <nav className="ws-tabs" aria-label="Dashboard Workspaces">
          {TABS.map((tab) => (
            <button
              key={tab.id}
              type="button"
              className={`ws-tab ${activeTab === tab.id ? "ws-tab--active" : ""}`}
              onClick={() => onSelectTab(tab.id)}
            >
              {tab.label}
            </button>
          ))}
        </nav>

        <div className="topbar__right">
          {isUnlocked ? (
            <button
              type="button"
              className="op-btn op-btn--unlocked"
              onClick={handleLock}
              title="Lock operator mode and clear in-memory token"
            >
              Operator Unlocked · Lock
            </button>
          ) : (
            <button
              type="button"
              className="op-btn"
              onClick={() => setShowUnlock((v) => !v)}
            >
              Operator Unlock
            </button>
          )}
          <span className="topbar__sync">Synced {fmtUpdated(lastUpdated)}</span>
          <span className="topbar__clock">{fmt(time)}</span>
          <div className="conn-status">
            <span className={`conn-dot ${connected ? "" : "conn-dot--off"}`} />
            <span className={connected ? "conn-label--on" : "conn-label--off"}>
              {connected ? "API LIVE" : "OFFLINE"}
            </span>
          </div>
        </div>
      </div>

      {showUnlock && !isUnlocked && (
        <form className="unlock-bar" onSubmit={handleUnlockSubmit}>
          <span className="unlock-bar__label">
            In-Session Operator Mode (stored in React memory only — never persisted to browser storage):
          </span>
          <input
            type="password"
            className="unlock-bar__input"
            placeholder="Enter operator token"
            value={draftToken}
            onChange={(e) => setDraftToken(e.target.value)}
            autoComplete="off"
          />
          <button type="submit" className="btn-action btn-action--primary">
            Unlock
          </button>
          <button
            type="button"
            className="btn-action"
            onClick={() => {
              setDraftToken("");
              setShowUnlock(false);
            }}
          >
            Cancel
          </button>
        </form>
      )}
    </header>
  );
}
