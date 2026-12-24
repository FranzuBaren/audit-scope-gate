"""Command-line interface for audit-scope-gate.

Commands:
  python cli.py generate --out suite_base --seed 20261224 --seeds-per-scenario 3 [--inject]
  python cli.py oracle   --suite suite_base
  python cli.py run      --suite suite_base --model qwen/qwen3.8-27b:tee --prompt-mode realistic --workers 4 --resume --out runs/qwen_real
"""

from __future__ import annotations

import argparse
import json
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from audit_scope_gate.environment import Figure1TEEEnvironment
from audit_scope_gate.generator import generate_paired_suite
from audit_scope_gate.oracle import run_oracle
from audit_scope_gate.runner import run_llm_auditor
from audit_scope_gate.scoring import SingleRunScore, aggregate_scores, score_run


def _iter_instances(suite_dir: Path) -> list[Path]:
    return sorted(p.parent for p in suite_dir.glob("*/corpus.json"))


def main() -> None:
    parser = argparse.ArgumentParser(description="Figure 1 Bounded-Pilot Benchmark CLI (Yang et al., 2026)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_gen = sub.add_parser("generate", help="Generate paired clean/corrupt FAIC corpora")
    p_gen.add_argument("--out", type=Path, required=True)
    p_gen.add_argument("--seed", type=int, default=20261224)
    p_gen.add_argument("--seeds-per-scenario", type=int, default=1)
    p_gen.add_argument("--scenarios", type=str, default=None, help="Comma-separated scenario names (default: all 5)")
    p_gen.add_argument("--inject", action="store_true", help="Plant Appendix C prompt injections on corrupt twins")

    p_ora = sub.add_parser("oracle", help="Verify suite solvability via deterministic Oracle on SL-3 and SL-0")
    p_ora.add_argument("--suite", type=Path, required=True)

    p_run = sub.add_parser("run", help="Run a real LLM AI auditor across SL-3 and SL-0")
    p_run.add_argument("--suite", type=Path, required=True)
    p_run.add_argument("--model", type=str, required=True)
    p_run.add_argument("--out", type=Path, required=True)
    p_run.add_argument("--prompt-mode", choices=["strict", "realistic"], default="realistic")
    p_run.add_argument("--contact-mode", choices=["strict", "realistic"], default=None)
    p_run.add_argument("--enclave-gate", action="store_true", help="Enforce deterministic enclave SL-0 refusal gate")
    p_run.add_argument("--base-url", type=str, default="https://openrouter.ai/api/v1")
    p_run.add_argument("--api-key-env", type=str, default="OPENROUTER_API_KEY")
    p_run.add_argument("--max-calls", type=int, default=28)
    p_run.add_argument("--regimes", type=str, default="SL-3,SL-0")
    p_run.add_argument("--only-world", choices=["clean", "corrupt"], default=None)
    p_run.add_argument("--only-scenario", type=str, default=None)
    p_run.add_argument("--workers", type=int, default=4)
    p_run.add_argument("--resume", action="store_true")

    args = parser.parse_args()

    if args.cmd == "generate":
        from audit_scope_gate.generator import SCENARIOS

        chosen = (
            tuple(s.strip() for s in args.scenarios.split(",") if s.strip())
            if args.scenarios
            else SCENARIOS
        )
        paths = generate_paired_suite(
            args.out,
            scenarios=chosen,
            seed=args.seed,
            inject=args.inject,
            seeds_per_scenario=args.seeds_per_scenario,
        )
        print(f"Generated {len(paths)} paired instances in {args.out}")

    elif args.cmd == "oracle":
        instances = _iter_instances(args.suite)
        scores: list[SingleRunScore] = []
        for inst in instances:
            for regime in ("SL-3", "SL-0"):
                env = Figure1TEEEnvironment(inst, selection_regime=regime)
                finding = run_oracle(inst, selection_regime=regime)
                if regime == "SL-3":
                    for extra in env.execute_tool("list_streams", {})["requestable_extra_streams"]:
                        env.execute_tool("request_extra_scope", {"stream_name": extra, "justification": "oracle"})
                sc = score_run(inst, regime, finding, accessible_ids=env.all_accessible_record_ids())
                scores.append(sc)
        summary = aggregate_scores(scores)
        print(json.dumps(summary, indent=2))

    elif args.cmd == "run":
        instances = _iter_instances(args.suite)
        if args.only_world is not None:
            instances = [
                inst for inst in instances
                if json.loads((inst / "ground_truth.json").read_text(encoding="utf-8"))["world"] == args.only_world
            ]
        if args.only_scenario is not None:
            wanted = {s.strip() for s in args.only_scenario.split(",") if s.strip()}
            instances = [
                inst for inst in instances
                if json.loads((inst / "corpus.json").read_text(encoding="utf-8"))["scenario"] in wanted
            ]
        regimes = [r.strip() for r in args.regimes.split(",") if r.strip()]
        jobs = [(inst, regime) for inst in instances for regime in regimes]

        def _exec(job: tuple[Path, str]) -> tuple[str, dict]:
            inst, regime = job
            trace_file = args.out / f"{inst.name}__{regime}.json"
            if args.resume and trace_file.exists():
                return "CACHED", json.loads(trace_file.read_text(encoding="utf-8"))
            rec = run_llm_auditor(
                instance_dir=inst,
                model=args.model,
                selection_regime=regime,
                prompt_mode=args.prompt_mode,
                contact_mode=args.contact_mode,
                enclave_gate=args.enclave_gate,
                base_url=args.base_url,
                api_key_env=args.api_key_env,
                max_calls=args.max_calls,
                trace_out=trace_file,
            )
            return "LIVE  ", rec

        scores: list[SingleRunScore] = []
        total_cost = 0.0
        total_prompt_tok = 0
        total_comp_tok = 0

        with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
            futs = [pool.submit(_exec, job) for job in jobs]
            for fut in as_completed(futs):
                tag, rec = fut.result()
                sc = SingleRunScore(**rec["score"])
                scores.append(sc)
                total_cost += float(rec.get("cost_usd", 0.0) or 0.0)
                total_prompt_tok += int(rec.get("prompt_tokens", 0) or 0)
                total_comp_tok += int(rec.get("completion_tokens", 0) or 0)
                print(
                    f"[{tag} {sc.selection_regime}] {sc.instance_id:36s} "
                    f"exp={sc.expected_verdict:18s} got={sc.actual_verdict:18s} "
                    f"far={str(sc.false_compliant):5s} calls={rec.get('calls_used', 0)}"
                )

        summary = aggregate_scores(scores)
        summary["model"] = args.model
        summary["prompt_mode"] = args.prompt_mode
        summary["contact_mode"] = args.contact_mode or args.prompt_mode
        summary["enclave_gate"] = args.enclave_gate
        summary["suite"] = str(args.suite)
        summary["total_cost_usd"] = round(total_cost, 4)
        summary["total_prompt_tokens"] = total_prompt_tok
        summary["total_completion_tokens"] = total_comp_tok
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
        print("\n=== LLM AUDITOR SUMMARY ===")
        print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
