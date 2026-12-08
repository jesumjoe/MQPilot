"""CLI entrypoint for MQPilot Stage 2 device simulator."""
import argparse
import json
import sys
from typing import Any, Dict, Optional

from .ground_truth import GroundTruthLogger
from .planner import generate_factorial_scenario, generate_spaced_scenario
from .runner import DeviceSimulatorRunner


def load_json(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def parse_args(argv: Optional[list] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="MQPilot IoT MQTT Device Simulator")
    p.add_argument(
        "--device",
        required=True,
        help="Device ID in profiles.json, or 'all' when using --dry-run-schedule",
    )
    p.add_argument(
        "--profiles",
        default="/traffic_gen/simulator/config/profiles.json",
        help="Path to profiles.json",
    )
    p.add_argument(
        "--scenario",
        default=None,
        help="Optional path to scenarios.json",
    )
    p.add_argument(
        "--only-attack-id",
        default=None,
        help="Run only the specified attack_id from scenarios.json",
    )
    p.add_argument(
        "--rebase-single-attack",
        action="store_true",
        help="When --only-attack-id is set, shift its window start to t=2.0s",
    )
    p.add_argument(
        "--seed",
        type=int,
        default=20261205,
        help="Deterministic RNG seed (logged at start and in ground truth)",
    )
    p.add_argument(
        "--time-scale",
        type=float,
        default=1.0,
        help="Simulation speed multiplier (1.0 = real time, 2.0 = 2x faster)",
    )
    p.add_argument(
        "--duration",
        type=float,
        default=0.0,
        help="Simulated duration in seconds (0 = run continuously)",
    )
    p.add_argument(
        "--sim-base-epoch",
        type=float,
        default=None,
        help="Base simulated UTC epoch seconds (defaults to profiles.json sim_default_base_epoch)",
    )
    p.add_argument(
        "--ground-truth",
        default="/traffic_gen/logs/ground_truth.jsonl",
        help="Output JSONL ground-truth file path",
    )
    p.add_argument(
        "--dry-run-schedule",
        action="store_true",
        help="Export deterministic planned schedule to --ground-truth without network I/O",
    )
    p.add_argument(
        "--spaced-schedule",
        action="store_true",
        help="Transform --scenario into spaced_attack_catalog using --seed and --spaced-gap-s",
    )
    p.add_argument(
        "--spaced-gap-s",
        type=float,
        default=600.0,
        help="Normal-traffic gap in simulated seconds before/between/after spaced attacks",
    )
    p.add_argument(
        "--spaced-attack-ids",
        default="",
        help="Optional comma-separated attack_id subset for spaced_attack_catalog",
    )
    p.add_argument(
        "--dry-run-spaced",
        action="store_true",
        help="Print spaced_attack_catalog schedule and simulated hours without running",
    )
    p.add_argument(
        "--factorial-schedule",
        action="store_true",
        help="Transform --scenario into spaced_attack_factorial using --seed and --spaced-gap-s",
    )
    p.add_argument(
        "--dry-run-factorial",
        action="store_true",
        help="Print spaced_attack_factorial schedule, sim hours, and scale-10 wall time without running",
    )
    return p.parse_args(argv)


def main(argv: Optional[list] = None) -> int:
    args = parse_args(argv)
    profiles_cfg = load_json(args.profiles)
    scenario_cfg = load_json(args.scenario) if args.scenario else None
    if (args.factorial_schedule or args.dry_run_factorial) and scenario_cfg is not None:
        subset = [x.strip() for x in args.spaced_attack_ids.split(",") if x.strip()] or None
        scenario_cfg, total_fact_s = generate_factorial_scenario(
            scenario_cfg, profiles_cfg, seed=args.seed, gap_s=args.spaced_gap_s, only_attack_ids=subset
        )
        if args.dry_run_factorial:
            wall_s10 = total_fact_s / 10.0
            print(f"spaced_attack_factorial seed={args.seed} gap_s={args.spaced_gap_s} instances={len(scenario_cfg['attacks'])} total_sim_s={total_fact_s} ({total_fact_s/3600.0:.2f} sim hours, ~{wall_s10/3600.0:.2f}h wall @ scale 10)")
            for a in scenario_cfg["attacks"]:
                tgt = ",".join(a["devices"]) if "devices" in a else a.get("device")
                print(f"  {a['attack_id']:28s} type={a['attack_type']:28s} target={tgt:20s} [{a['start']}s .. {a['end']}s]")
            return 0
    elif (args.spaced_schedule or args.dry_run_spaced) and scenario_cfg is not None:
        subset = [x.strip() for x in args.spaced_attack_ids.split(",") if x.strip()] or None
        scenario_cfg, total_spaced_s = generate_spaced_scenario(
            scenario_cfg, profiles_cfg, seed=args.seed, gap_s=args.spaced_gap_s, only_attack_ids=subset
        )
        if args.dry_run_spaced:
            print(f"spaced_attack_catalog seed={args.seed} gap_s={args.spaced_gap_s} total_sim_s={total_spaced_s} ({total_spaced_s/3600.0:.2f} sim hours)")
            for a in scenario_cfg["attacks"]:
                tgt = ",".join(a["devices"]) if "devices" in a else a.get("device")
                print(f"  {a['attack_id']:<28} type={a['attack_type']:<28} target={tgt:<20} [{a['start']}s .. {a['end']}s]")
            return 0
    sim_base_epoch = (
        float(args.sim_base_epoch)
        if args.sim_base_epoch is not None
        else float(profiles_cfg.get("sim_default_base_epoch", 1796448000.0))
    )

    print(
        f"[cli] starting simulator seed={args.seed} time_scale={args.time_scale} "
        f"device={args.device} duration={args.duration} dry_run={args.dry_run_schedule} "
        f"ground_truth={args.ground_truth}",
        flush=True,
    )

    gt_logger = GroundTruthLogger(
        path=args.ground_truth,
        seed=args.seed,
        time_scale=args.time_scale,
        sim_base_epoch=sim_base_epoch,
    )

    if args.dry_run_schedule:
        dur = args.duration if args.duration > 0 else 180.0
        target_devices = (
            list(profiles_cfg["devices"].keys())
            if args.device == "all"
            else [args.device]
        )
        total = 0
        for dev_id in target_devices:
            runner = DeviceSimulatorRunner(
                profiles_cfg=profiles_cfg,
                device_id=dev_id,
                seed=args.seed,
                time_scale=args.time_scale,
                sim_base_epoch=sim_base_epoch,
                gt_logger=gt_logger,
                scenario_cfg=scenario_cfg,
                only_attack_id=args.only_attack_id,
                rebase_single_attack=args.rebase_single_attack,
            )
            total += runner.export_dry_run(dur)
        print(
            f"[cli] dry-run exported {total} events (seed={args.seed}, time_scale={args.time_scale})",
            flush=True,
        )
        return 0

    if args.device == "all":
        print("Error: live mode requires a single --device per container", file=sys.stderr)
        return 2

    runner = DeviceSimulatorRunner(
        profiles_cfg=profiles_cfg,
        device_id=args.device,
        seed=args.seed,
        time_scale=args.time_scale,
        sim_base_epoch=sim_base_epoch,
        gt_logger=gt_logger,
        scenario_cfg=scenario_cfg,
        only_attack_id=args.only_attack_id,
        rebase_single_attack=args.rebase_single_attack,
    )
    runner.run(args.duration)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
