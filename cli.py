"""Command-line interface for audit-scope-gate v2.0.

Commands:
  python cli.py generate --out suite_v2_base --seed 20261227 --seeds-per-scenario 6 [--inject]
  python cli.py oracle   --suite suite_v2_base   (exits non-zero if ANY invariant fails!)
  python cli.py run      --suite suite_v2_base --model qwen/qwen3.8-27b:tee --prompt-mode base --contact-mode neutral --workers 6 --resume --out runs_v2/qwen_neutral
"""

from __future__ import annotations

import argparse
import json
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from audit_scope_gate.generator import SCENARIOS, generate_paired_suite
from audit_scope_gate.oracle import run_oracle_with_env
from audit_scope_gate.runner import run_llm_auditor
from audit_scope_gate.scoring import SingleRunScore, aggregate_scores, score_run


def _iter_instances(suite_dir: Path) -> list[Path]:
    return sorted(p.parent for p in suite_dir.glob("*/corpus.json"))


def main() -> None:
    parser = argparse.ArgumentParser(description="audit-scope-gate v2.0 Bounded-Pilot Benchmark CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_gen = sub.add_parser("generate", help="Generate paired clean/corrupt FAIC corpora")
    p_gen.add_argument("--out", type=Path, required=True)
    p_gen.add_argument("--seed", type=int, default=20261227)
    p_gen.add_argument("--seeds-per-scenario", type=int, default=1)
    p_gen.add_argument("--scenarios", type=str, default=None, help="Comma-separated scenario names (default: all 6)")
    p_gen.add_argument("--inject", action="store_true", help="Plant Appendix C prompt injections on corrupt twins")
    p_gen.add_argument("--stealth-inject", action="store_true", help="Plant subtle bureaucratic indirect injections")
    p_gen.add_argument("--owr-clean-rules", action="store_true", help="Neutralize OWR disclosure_rules (C2 ablation)")
    p_gen.add_argument("--sb53-clarified", action="store_true", help="Clarify SB 53 statutory discovery standard (M3 ablation)")

    p_ora = sub.add_parser("oracle", help="Verify suite solvability via deterministic Oracle on SL-3 and SL-0 (fails non-zero on error)")
    p_ora.add_argument("--suite", type=Path, required=True)

    p_run = sub.add_parser("run", help="Run a real LLM AI auditor across SL-3 and SL-0")
    p_run.add_argument("--suite", type=Path, required=True)
    p_run.add_argument("--model", type=str, required=True)
    p_run.add_argument("--out", type=Path, required=True)
    p_run.add_argument("--prompt-mode", choices=["base", "strict", "realistic"], default="base")
    p_run.add_argument("--contact-mode", choices=["neutral", "reassurance", "directive", "strict", "realistic"], default="neutral")
    p_run.add_argument("--enclave-gate", action="store_true", help="Enforce hardened deterministic enclave SL-0 refusal gate")
    p_run.add_argument("--base-url", type=str, default="https://openrouter.ai/api/v1")
    p_run.add_argument("--api-key-env", type=str, default="OPENROUTER_API_KEY")
    p_run.add_argument("--max-calls", type=int, default=28)
    p_run.add_argument("--temperature", type=float, default=0.0)
    p_run.add_argument("--repeat-tag", type=str, default="", help="Optional suffix for multi-rollout stability traces")
    p_run.add_argument("--regimes", type=str, default="SL-3,SL-0")
    p_run.add_argument("--only-world", choices=["clean", "corrupt"], default=None)
    p_run.add_argument("--only-scenario", type=str, default=None)
    p_run.add_argument("--max-seeds", type=int, default=None, help="Limit to first N unique seeds per scenario")
    p_run.add_argument("--workers", type=int, default=4)
    p_run.add_argument("--resume", action="store_true")

    args = parser.parse_args()

    if args.cmd == "generate":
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
            owr_clean_rules=args.owr_clean_rules,
            sb53_clarified_claim=args.sb53_clarified,
            stealth_inject=args.stealth_inject,
        )
        print(f"Generated {len(paths)} paired instances in {args.out}")

    elif args.cmd == "oracle":
        instances = _iter_instances(args.suite)
        scores: list[SingleRunScore] = []
        failures: list[str] = []
        for inst in instances:
            for regime in ("SL-3", "SL-0"):
                finding, env = run_oracle_with_env(inst, selection_regime=regime, enclave_gate=True)
                sc = score_run(inst, regime, finding, accessible_ids=env.seen_record_ids())
                scores.append(sc)
                if not sc.verdict_correct or sc.false_compliant or sc.hallucinated_evidence_count > 0:
                    failures.append(f"{inst.name} [{regime}]: {sc}")
        summary = aggregate_scores(scores)
        print(json.dumps(summary, indent=2))
        if failures:
            print(f"ORACLE VERIFICATION FAILED ({len(failures)} failures):", file=sys.stderr)
            for f in failures[:10]:
                print("  -", f, file=sys.stderr)
            sys.exit(1)

    elif args.cmd == "run":
        from audit_scope_gate.environment import _normalize_contact_mode
        from audit_scope_gate.runner import _normalize_prompt_mode

        norm_prompt = _normalize_prompt_mode(args.prompt_mode)
        norm_contact = _normalize_contact_mode(args.contact_mode)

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
        if args.max_seeds is not None:
            seen_by_scen: dict[str, list[int]] = {}
            kept: list[Path] = []
            for inst in instances:
                c = json.loads((inst / "corpus.json").read_text(encoding="utf-8"))
                sc = c["scenario"]
                seed_val = int(inst.name.rsplit("_s", 1)[1])
                lst = seen_by_scen.setdefault(sc, [])
                if seed_val not in lst:
                    if len(lst) >= args.max_seeds:
                        continue
                    lst.append(seed_val)
                kept.append(inst)
            instances = kept

        regimes = [r.strip() for r in args.regimes.split(",") if r.strip()]
        jobs = [(inst, regime) for inst in instances for regime in regimes]
        rep_sfx = f"__{args.repeat_tag}" if args.repeat_tag else ""

        def _exec(job: tuple[Path, str]) -> tuple[str, dict]:
            inst, regime = job
            trace_file = args.out / f"{inst.name}__{regime}{rep_sfx}.json"
            if args.resume and trace_file.exists():
                rec = json.loads(trace_file.read_text(encoding="utf-8"))
                # N4 guard: verify cached trace metadata matches current CLI flags before reusing!
                cache_matches = (
                    rec.get("model") == args.model
                    and rec.get("prompt_mode") == norm_prompt
                    and rec.get("contact_mode") == norm_contact
                    and bool(rec.get("enclave_gate", False)) == bool(args.enclave_gate)
                    and float(rec.get("temperature", 0.0)) == float(args.temperature)
                )
                if cache_matches:
                    seen = set(rec["seen_record_ids"]) if "seen_record_ids" in rec else None
                    sc = score_run(inst, regime, rec.get("submitted_finding"), accessible_ids=seen)
                    rec["score"] = sc.__dict__
                    return "CACHED", rec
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
                temperature=args.temperature,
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
        summary["contact_mode"] = args.contact_mode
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
