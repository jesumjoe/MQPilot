"""Concise Stage 4A campaign progress & QC status reporter (<= 20 lines, stdlib only)."""
import argparse
import glob
import json
import os


REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main() -> int:
    p = argparse.ArgumentParser(description="Show concise campaign status (<= 20 lines)")
    p.add_argument("--manifest", default="")
    p.add_argument("--state", default=os.path.join(REPO_ROOT, "data", "campaign_state.json"))
    args = p.parse_args()

    if os.path.exists(args.state):
        with open(args.state, "r", encoding="utf-8") as fh:
            st = json.load(fh)
        print(
            f"Campaign: {st.get('manifest')} | status={st.get('status')} | "
            f"progress={st.get('completed_count')}/{st.get('total_runs')} | "
            f"current={st.get('current_run')} | updated={st.get('updated_utc')}"
        )
    else:
        print("Campaign: no active campaign_state.json found")

    target_ids = None
    if args.manifest and os.path.exists(args.manifest):
        with open(args.manifest, "r", encoding="utf-8") as fh:
            target_ids = [r["run_id"] for r in json.load(fh).get("runs", [])]

    qc_files = sorted(glob.glob(os.path.join(REPO_ROOT, "data", "runs", "*", "qc_report.json")))
    rows = []
    for qf in qc_files:
        rid = os.path.basename(os.path.dirname(qf))
        if target_ids is not None and rid not in target_ids:
            continue
        with open(qf, "r", encoding="utf-8") as fh:
            q = json.load(fh)
        rows.append((rid, q))

    passed = sum(1 for _, q in rows if q.get("qc_passed"))
    failed = len(rows) - passed
    print(f"Runs on disk: {len(rows)} (PASS={passed}, FAIL={failed})")
    for rid, q in rows[-14:]:
        tag = "PASS" if q.get("qc_passed") else "FAIL"
        rsn = ",".join(q.get("reasons", ["OK"]))
        print(
            f"  {rid:<24} {tag:<4} pubs={q.get('reconcile_detail'):<9} "
            f"unjoined={q.get('unjoined_events')} late={q.get('late_dropped_events')} "
            f"p99={q.get('timing_p99_ms')}ms [{rsn}]"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
