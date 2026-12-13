"""Step A5: Minimal Simulation Control UI & Backend (Instance 1: Simulation, Python stdlib only)."""
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import subprocess
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCENARIOS_PATH = os.path.join(REPO_ROOT, "traffic_gen", "simulator", "config", "scenarios.json")
SIM_UI_PORT = int(os.environ.get("SIM_UI_PORT", "8085"))

DEV_TO_CONTAINER = {
    "temp-sensor-01": "sim_temp_sensor_01",
    "humidity-sensor-02": "sim_humidity_sensor_02",
    "camera-01": "sim_camera_01",
    "smart-switch-01": "sim_smart_switch_01",
    "door-sensor-01": "sim_door_sensor_01",
    "smart-plug-01": "sim_smart_plug_01",
    "attacker_kali": "attacker_kali",
}


def load_scenario_catalog(scenarios_path: str = SCENARIOS_PATH) -> List[Dict[str, Any]]:
    with open(scenarios_path, "r", encoding="utf-8") as fh:
        cfg = json.load(fh)
    items: List[Dict[str, Any]] = [
        {
            "id": "normal",
            "kind": "normal",
            "type": "normal_baseline",
            "targets": [d for d in DEV_TO_CONTAINER if d != "attacker_kali"],
            "description": "Normal baseline traffic across all 6 simulated IoT devices",
        }
    ]
    for a in cfg.get("attacks", []):
        targets = list(a["devices"]) if "devices" in a else [str(a.get("device", ""))]
        items.append({
            "id": a["attack_id"],
            "kind": "attack",
            "type": a["attack_type"],
            "targets": targets,
            "description": a.get("description", a["attack_type"]),
        })
    for b in cfg.get("benign_scenarios", []):
        targets = list(b["devices"]) if "devices" in b else [str(b.get("device", ""))]
        items.append({
            "id": b["scenario_id"],
            "kind": "benign",
            "type": b.get("benign_type", "normal_sync"),
            "targets": targets,
            "description": b.get("description", b["scenario_id"]),
        })
    return items


def build_scenario_commands(
    scenario_id: str,
    seed: int = 20261205,
    time_scale: float = 1.0,
    duration_s: float = 60.0,
    gt_path: str = "/traffic_gen/logs/sim_ui_gt.jsonl",
    scenarios_path: str = SCENARIOS_PATH,
) -> List[Tuple[str, List[str]]]:
    """Build exact docker exec commands identical to scripted CLI runs (shell=False)."""
    catalog = {item["id"]: item for item in load_scenario_catalog(scenarios_path)}
    if scenario_id not in catalog:
        raise ValueError(f"Unknown scenario_id: {scenario_id}")
    spec = catalog[scenario_id]
    targets = spec["targets"]
    cmds: List[Tuple[str, List[str]]] = []

    if targets == ["attacker_kali"]:
        cmds.append((
            "attacker_kali",
            [
                "docker", "exec", "attacker_kali",
                "bash", "/traffic_gen/simulator/kali_sim_client.sh",
                scenario_id, gt_path, str(int(seed)), str(float(time_scale)),
            ],
        ))
        return cmds

    for dev_id in targets:
        cname = DEV_TO_CONTAINER[dev_id]
        argv = [
            "docker", "exec", cname,
            "python3", "-u", "-m", "simulator.cli",
            "--device", dev_id,
            "--seed", str(int(seed)),
            "--time-scale", str(float(time_scale)),
            "--duration", str(float(duration_s)),
            "--ground-truth", gt_path,
        ]
        if scenario_id != "normal":
            argv.extend([
                "--scenario", "/traffic_gen/simulator/config/scenarios.json",
                "--only-attack-id", scenario_id,
                "--rebase-single-attack",
            ])
        cmds.append((cname, argv))
    return cmds


class SimulationController:
    """Manages active UI-launched scenarios with clean process reaping & container cleanup."""

    def __init__(self, scenarios_path: str = SCENARIOS_PATH, popen_cls=subprocess.Popen, run_fn=subprocess.run) -> None:
        self.scenarios_path = scenarios_path
        self._popen = popen_cls
        self._run = run_fn
        self._lock = threading.Lock()
        self._procs: List[Tuple[str, Any]] = []
        self._active: Optional[Dict[str, Any]] = None

    def _refresh_locked(self) -> None:
        still = []
        for cname, proc in self._procs:
            if proc.poll() is None:
                still.append((cname, proc))
            else:
                try:
                    proc.wait(timeout=0.1)
                except Exception:
                    pass
        self._procs = still
        if not self._procs and self._active and self._active.get("running"):
            self._active["running"] = False
            self._active["ended_at"] = time.time()

    def status(self) -> Dict[str, Any]:
        with self._lock:
            self._refresh_locked()
            if not self._active:
                return {"running": False, "scenario_id": None, "containers": [], "commands": []}
            return dict(self._active)

    def start(
        self,
        scenario_id: str,
        seed: int = 20261205,
        time_scale: float = 1.0,
        duration_s: float = 60.0,
        gt_path: str = "/traffic_gen/logs/sim_ui_gt.jsonl",
    ) -> Dict[str, Any]:
        cmds = build_scenario_commands(scenario_id, seed, time_scale, duration_s, gt_path, self.scenarios_path)
        with self._lock:
            self._refresh_locked()
            if self._procs:
                raise RuntimeError("A scenario is already running; stop it before starting another.")
            for cname, argv in cmds:
                proc = self._popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, shell=False)
                self._procs.append((cname, proc))
            self._active = {
                "running": True,
                "scenario_id": scenario_id,
                "seed": int(seed),
                "time_scale": float(time_scale),
                "duration_s": float(duration_s),
                "gt_path": gt_path,
                "containers": [c for c, _ in cmds],
                "commands": [argv for _, argv in cmds],
                "started_at": time.time(),
            }
            return dict(self._active)

    def stop(self) -> Dict[str, Any]:
        with self._lock:
            targets = sorted({c for c, _ in self._procs} | set((self._active or {}).get("containers", [])))
            for _, proc in self._procs:
                try:
                    proc.terminate()
                    proc.wait(timeout=5.0)
                except Exception:
                    try:
                        proc.kill()
                        proc.wait(timeout=2.0)
                    except Exception:
                        pass
            self._procs = []
            gt_marker = str((self._active or {}).get("gt_path", "/traffic_gen/logs/sim_ui_gt.jsonl"))
            for cname in targets:
                marker = "kali_sim_client.sh" if cname == "attacker_kali" else gt_marker
                kill_py = (
                    f"import glob,os,signal; me=os.getpid(); "
                    f"[os.kill(int(p.split('/')[2]), signal.SIGTERM) "
                    f"for p in glob.glob('/proc/[0-9]*/cmdline') "
                    f"if int(p.split('/')[2]) not in (1, me) and {marker!r} in open(p,'rb').read().decode('utf-8','ignore')]"
                )
                self._run(["docker", "exec", cname, "python3", "-c", kill_py], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
            if self._active:
                self._active["running"] = False
                self._active["ended_at"] = time.time()
            return {"stopped": True, "containers_cleaned": targets}


HTML_PAGE = """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>MQPilot Simulation Control UI</title>
<style>body{font-family:system-ui,sans-serif;max-width:760px;margin:2rem auto;padding:0 1rem;background:#0f172a;color:#e2e8f0}
select,input,button{padding:8px 10px;margin:4px;border-radius:6px;border:1px solid #334155;background:#1e293b;color:#f8fafc}
button{cursor:pointer;font-weight:600} .start{background:#10b981;color:#052e16} .stop{background:#ef4444;color:#fff}
pre{background:#020617;padding:12px;border-radius:8px;overflow:auto}</style></head>
<body>
<h1>MQPilot — Simulation Control UI (Instance 1)</h1>
<p>Starts/stops seeded scenarios identically to the CLI runner; all MQTT traffic routes through <code>edge_sensor</code>.</p>
<div>
  <label for="scen">Scenario:</label><select id="scen"></select><br>
  <label for="seed">Seed:</label><input id="seed" type="number" value="9101">
  <label for="scale">Scale:</label><input id="scale" type="number" step="0.5" value="1.0">
  <label for="dur">Duration (s):</label><input id="dur" type="number" value="30"><br>
  <button class="start" onclick="startScen()">Start Scenario</button>
  <button class="stop" onclick="stopScen()">Stop Scenario</button>
</div>
<h3>Live Status</h3>
<pre id="status">Loading...</pre>
<script>
async function loadScenarios(){
  const r = await fetch('/api/scenarios'); const list = await r.json();
  const sel = document.getElementById('scen');
  sel.innerHTML = list.map(s => `<option value="${s.id}">[${s.kind}] ${s.id} (${s.targets.join(',')})</option>`).join('');
}
async function refresh(){
  const r = await fetch('/api/status');
  document.getElementById('status').textContent = JSON.stringify(await r.json(), null, 2);
}
async function startScen(){
  const body = {scenario_id: document.getElementById('scen').value, seed: Number(document.getElementById('seed').value), time_scale: Number(document.getElementById('scale').value), duration_s: Number(document.getElementById('dur').value)};
  await fetch('/api/start', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body)});
  refresh();
}
async function stopScen(){
  await fetch('/api/stop', {method:'POST'});
  refresh();
}
loadScenarios(); refresh(); setInterval(refresh, 2000);
</script>
</body></html>"""


def make_handler(controller: SimulationController):
    class Handler(BaseHTTPRequestHandler):
        def _send_json(self, code: int, obj: Any) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if self.path == "/" or self.path.startswith("/?"):
                raw = HTML_PAGE.encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            elif self.path == "/api/scenarios":
                self._send_json(HTTPStatus.OK, load_scenario_catalog(controller.scenarios_path))
            elif self.path == "/api/status":
                self._send_json(HTTPStatus.OK, controller.status())
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0") or "0")
            body = json.loads(self.rfile.read(length).decode("utf-8")) if length > 0 else {}
            if self.path == "/api/start":
                try:
                    res = controller.start(
                        scenario_id=str(body.get("scenario_id", "")),
                        seed=int(body.get("seed", 20261205)),
                        time_scale=float(body.get("time_scale", 1.0)),
                        duration_s=float(body.get("duration_s", 60.0)),
                        gt_path=str(body.get("gt_path", "/traffic_gen/logs/sim_ui_gt.jsonl")),
                    )
                    self._send_json(HTTPStatus.OK, res)
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                except RuntimeError as exc:
                    self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
            elif self.path == "/api/stop":
                self._send_json(HTTPStatus.OK, controller.stop())
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})

        def log_message(self, fmt, *args) -> None:
            return

    return Handler


if __name__ == "__main__":
    ctrl = SimulationController()
    print(f"MQPilot Simulation Control UI listening on http://127.0.0.1:{SIM_UI_PORT}", flush=True)
    ThreadingHTTPServer(("127.0.0.1", SIM_UI_PORT), make_handler(ctrl)).serve_forever()
