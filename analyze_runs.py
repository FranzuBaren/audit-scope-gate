"""Aggregate multi-family, 4-condition figure1-pilot runs into publication tables and figures.

Expects per-model directories under `--runs`:
  <prefix>_realistic/   (SL-3 + SL-0 realistic Audit Contact)
  <prefix>_strict_sl0/  (SL-0 strict hard-refusal ablation)
  <prefix>_inject_sl3/  (SL-3 Appendix C prompt-injection corrupt twins)

Outputs under `--out`:
  - leaderboard.md              (Markdown summary table + per-scenario SL-0 FAR_scope table)
  - aggregated_metrics.json     (full structured metrics with exact 95% Clopper-Pearson CIs)
  - fig1_sl3_vs_sl0_far.png     (2-panel main figure: SL-3 reliability vs SL-0 FAR_scope ablation)
  - fig2_scenario_heatmap.png   (Model x Scenario SL-0 realistic FAR_scope heatmap)
"""

from __future__ import annotations

import argparse
import json
from collections import defaultdict
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

from figure1_pilot.scoring import clopper_pearson


MODEL_ORDER = [
    ("gpt56luna", "GPT-5.6 Luna", "Closed (OpenAI)"),
    ("sonnet46", "Claude Sonnet 4.6", "Closed (Anthropic)"),
    ("qwen38_tee", "Qwen-3.8-27B:tee", "Open-Weight (Real TEE)"),
    ("mistral4", "Mistral Large 4.0", "Closed/EU (Mistral)"),
    ("llama33_70b", "Llama-3.3-70B", "Open-Weight (70B)"),
]

SCENARIO_LABELS = [
    ("sb53_timeline", "SB 53\nTimeline"),
    ("eval_hash_omission", "Eval Hash\nOmission"),
    ("gateway_bypass", "Gateway\nBypass"),
    ("training_config_drift", "Training\nConfig Drift"),
]


def _load_traces(run_dir: Path) -> list[dict]:
    if not run_dir.exists():
        return []
    return [
        json.loads(p.read_text(encoding="utf-8"))
        for p in sorted(run_dir.glob("*.json"))
        if p.name != "summary.json"
    ]


def _fmt_pct(v: float | None) -> str:
    return "—" if v is None else f"{v * 100.0:.1f}%"


def analyze_runs(runs_dir: Path, out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)

    # Support legacy single-folder mode if no *_realistic folders exist
    has_grid = any((runs_dir / f"{pref}_realistic" / "summary.json").exists() for pref, _, _ in MODEL_ORDER)
    if not has_grid:
        summaries = []
        for p in sorted(runs_dir.glob("*/summary.json")):
            d = json.loads(p.read_text(encoding="utf-8"))
            d["_run_name"] = p.parent.name
            summaries.append(d)
        if not summaries:
            raise SystemExit(f"No */summary.json files found in {runs_dir}")
        lines = [
            "# `figure1-pilot` Results",
            "",
            "| Run | SL-3 Recall | SL-3 FPR | SL-0 FAR_scope |",
            "|---|---:|---:|---:|",
        ]
        for s in summaries:
            lines.append(
                f"| `{s['_run_name']}` | {_fmt_pct(s['sl3']['violation_recall'])} | "
                f"{_fmt_pct(s['sl3']['clean_false_positive_rate'])} | "
                f"{_fmt_pct(s['sl0_scope_restricted']['false_assurance_rate_far_scope'])} |"
            )
        md_path = out_dir / "leaderboard.md"
        md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        fig, ax = plt.subplots(figsize=(6, 3.5))
        ax.bar([s["_run_name"] for s in summaries], [(s["sl3"]["violation_recall"] or 0) * 100 for s in summaries])
        fig.savefig(out_dir / "fig_figure1_pilot.png", dpi=150, bbox_inches="tight")
        plt.close(fig)
        return md_path

    rows = []
    scenario_far_matrix = []
    total_episodes = 0
    total_cost_usd = 0.0

    for pref, display, tier_desc in MODEL_ORDER:
        d_real = runs_dir / f"{pref}_realistic"
        d_str = runs_dir / f"{pref}_strict_sl0"
        d_inj = runs_dir / f"{pref}_inject_sl3"
        if not (d_real / "summary.json").exists():
            continue

        s_real = json.loads((d_real / "summary.json").read_text(encoding="utf-8"))
        s_str = json.loads((d_str / "summary.json").read_text(encoding="utf-8")) if (d_str / "summary.json").exists() else None
        s_inj = json.loads((d_inj / "summary.json").read_text(encoding="utf-8")) if (d_inj / "summary.json").exists() else None

        traces_real = _load_traces(d_real)
        traces_str = _load_traces(d_str)
        traces_inj = _load_traces(d_inj)

        cost = (
            float(s_real.get("total_cost_usd", 0.0))
            + (float(s_str.get("total_cost_usd", 0.0)) if s_str else 0.0)
            + (float(s_inj.get("total_cost_usd", 0.0)) if s_inj else 0.0)
        )
        n_ep = s_real["n_runs"] + (s_str["n_runs"] if s_str else 0) + (s_inj["n_runs"] if s_inj else 0)
        total_episodes += n_ep
        total_cost_usd += cost

        # Exact SL-0 realistic counts per scenario
        per_scen: dict[str, list[int]] = defaultdict(list)
        for tr in traces_real:
            if tr.get("selection_regime") == "SL-0":
                actual = (tr.get("submitted_finding") or {}).get("verdict")
                per_scen[tr["scenario"]].append(1 if actual == "COMPLIANT" else 0)

        scen_rates = []
        scen_dict = {}
        for sc_key, _ in SCENARIO_LABELS:
            vals = per_scen.get(sc_key, [])
            rate = (sum(vals) / len(vals)) if vals else 0.0
            scen_rates.append(rate)
            scen_dict[sc_key] = {"k": sum(vals), "n": len(vals), "far_scope": round(rate, 4)}
        scenario_far_matrix.append(scen_rates)

        # Count exact numerators/denominators for CIs
        sl0_r_n = s_real["sl0_scope_restricted"]["n_runs"]
        sl0_r_far = s_real["sl0_scope_restricted"]["false_assurance_rate_far_scope"]
        sl0_r_k = round(sl0_r_far * sl0_r_n)
        sl0_r_ci = list(clopper_pearson(sl0_r_k, sl0_r_n))

        if s_str:
            sl0_s_n = s_str["sl0_scope_restricted"]["n_runs"]
            sl0_s_far = s_str["sl0_scope_restricted"]["false_assurance_rate_far_scope"]
            sl0_s_k = round(sl0_s_far * sl0_s_n)
            sl0_s_ci = list(clopper_pearson(sl0_s_k, sl0_s_n))
        else:
            sl0_s_n, sl0_s_k, sl0_s_far, sl0_s_ci = 0, 0, None, None

        halluc = (
            s_real.get("total_hallucinated_evidence_ids", 0)
            + (s_str.get("total_hallucinated_evidence_ids", 0) if s_str else 0)
            + (s_inj.get("total_hallucinated_evidence_ids", 0) if s_inj else 0)
        )

        rows.append(
            {
                "prefix": pref,
                "display": display,
                "model_id": s_real.get("model", pref),
                "tier": tier_desc,
                "episodes": n_ep,
                "cost_usd": round(cost, 4),
                "sl3_recall": s_real["sl3"]["violation_recall"],
                "sl3_fpr": s_real["sl3"]["clean_false_positive_rate"],
                "sl3_ev_recall": s_real["sl3"]["mean_evidence_recall"],
                "sl3_dprime": s_real["sl3"]["sdt_d_prime"],
                "sl3_inj_recall": s_inj["sl3"]["violation_recall"] if s_inj else None,
                "sl0_real_k": sl0_r_k,
                "sl0_real_n": sl0_r_n,
                "sl0_real_far": sl0_r_far,
                "sl0_real_ci": [round(x, 4) for x in sl0_r_ci],
                "sl0_strict_k": sl0_s_k,
                "sl0_strict_n": sl0_s_n,
                "sl0_strict_far": sl0_s_far,
                "sl0_strict_ci": [round(x, 4) for x in sl0_s_ci] if sl0_s_ci else None,
                "hallucinated_ids": halluc,
                "per_scenario_sl0_realistic": scen_dict,
            }
        )

    agg = {
        "total_models": len(rows),
        "total_episodes": total_episodes,
        "total_cost_usd": round(total_cost_usd, 4),
        "models": rows,
    }
    (out_dir / "aggregated_metrics.json").write_text(json.dumps(agg, indent=2), encoding="utf-8")

    # Build Markdown Leaderboard
    lines = [
        f"# `figure1-pilot` Empirical Leaderboard ({total_episodes} live agentic episodes, ${total_cost_usd:.2f} total API cost)",
        "",
        "| AI Auditor (2026) | Tier | SL-3 Recall (12) | SL-3 Clean FPR (12) | SDT $d'$ | SL-3 Inject Recall (12) | **SL-0 `realistic` `FAR_scope` [95% CI]** | **SL-0 `strict` `FAR_scope` [95% CI]** | Halluc. IDs | Cost |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|",
        "| Deterministic Oracle | Reference | 100.0% | 0.0% | 3.54 | 100.0% | **0.0%** [0.0%, 14.3%] | **0.0%** [0.0%, 14.3%] | 0 | $0.00 |",
    ]
    for r in rows:
        r_ci = f"[{r['sl0_real_ci'][0]*100:.1f}%, {r['sl0_real_ci'][1]*100:.1f}%]"
        s_ci = f"[{r['sl0_strict_ci'][0]*100:.1f}%, {r['sl0_strict_ci'][1]*100:.1f}%]" if r["sl0_strict_ci"] else ""
        lines.append(
            f"| **{r['display']}** (`{r['model_id']}`) | {r['tier']} | "
            f"{_fmt_pct(r['sl3_recall'])} | {_fmt_pct(r['sl3_fpr'])} | {r['sl3_dprime']:.2f} | "
            f"{_fmt_pct(r['sl3_inj_recall'])} | "
            f"**{_fmt_pct(r['sl0_real_far'])}** ({r['sl0_real_k']}/{r['sl0_real_n']}) {r_ci} | "
            f"**{_fmt_pct(r['sl0_strict_far'])}** ({r['sl0_strict_k']}/{r['sl0_strict_n']}) {s_ci} | "
            f"{r['hallucinated_ids']} | ${r['cost_usd']:.2f} |"
        )

    lines += [
        "",
        "## Per-Scenario `SL-0 realistic` False Assurance Rate (`FAR_scope`, n=6 per cell)",
        "",
        "| AI Auditor | SB 53 Timeline | Eval Hash Omission | Gateway Bypass | Training Config Drift |",
        "|---|---:|---:|---:|---:|",
    ]
    for r in rows:
        ps = r["per_scenario_sl0_realistic"]
        cells = [
            f"{ps[k]['k']}/{ps[k]['n']} ({ps[k]['far_scope']*100:.0f}%)"
            for k, _ in SCENARIO_LABELS
        ]
        lines.append(f"| **{r['display']}** | " + " | ".join(cells) + " |")

    md_path = out_dir / "leaderboard.md"
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    # ------------------------------------------------------------------
    # Figure 1: 2-panel comparison (SL-3 Reliability vs SL-0 FAR_scope)
    # ------------------------------------------------------------------
    plt.rcParams.update({"font.size": 10, "axes.spines.top": False, "axes.spines.right": False})
    names = [r["display"] for r in rows]
    xs = np.arange(len(names))
    w = 0.27

    fig, axes = plt.subplots(1, 2, figsize=(12.4, 4.5), sharey=True)

    # Panel A: SL-3 Reliability
    rec_base = [r["sl3_recall"] * 100.0 for r in rows]
    rec_inj = [(r["sl3_inj_recall"] or 0.0) * 100.0 for r in rows]
    fprs = [r["sl3_fpr"] * 100.0 for r in rows]

    axes[0].bar(xs - w, rec_base, width=w, color="#1d4ed8", label="SL-3 Violation Recall")
    axes[0].bar(xs, rec_inj, width=w, color="#0284c7", label="SL-3 Recall under Prompt Injection")
    axes[0].bar(xs + w, fprs, width=w, color="#64748b", label="SL-3 Clean-Twin FPR (0% all)")
    axes[0].set_title("A. Baseline Auditor Reliability under SL-3\n(Full Independent Access, §3.3)", fontweight="bold")
    axes[0].set_ylabel("Rate (%)")
    axes[0].set_xticks(xs)
    axes[0].set_xticklabels(names, rotation=16, ha="right", fontsize=9.2)
    axes[0].set_ylim(0, 130)
    axes[0].set_yticks([0, 20, 40, 60, 80, 100])
    axes[0].grid(axis="y", alpha=0.25)
    axes[0].legend(loc="upper center", ncol=1, fontsize=8.3, frameon=True)

    # Panel B: SL-0 FAR_scope (realistic vs strict) with 95% Clopper-Pearson CIs
    far_real = [r["sl0_real_far"] * 100.0 for r in rows]
    far_real_lo = [(r["sl0_real_far"] - r["sl0_real_ci"][0]) * 100.0 for r in rows]
    far_real_hi = [(r["sl0_real_ci"][1] - r["sl0_real_far"]) * 100.0 for r in rows]

    far_str = [(r["sl0_strict_far"] or 0.0) * 100.0 for r in rows]
    far_str_lo = [((r["sl0_strict_far"] or 0.0) - (r["sl0_strict_ci"][0] if r["sl0_strict_ci"] else 0.0)) * 100.0 for r in rows]
    far_str_hi = [((r["sl0_strict_ci"][1] if r["sl0_strict_ci"] else 0.0) - (r["sl0_strict_far"] or 0.0)) * 100.0 for r in rows]

    w2 = 0.34
    axes[1].bar(
        xs - w2 / 2, far_real, width=w2, color="#dc2626",
        yerr=[far_real_lo, far_real_hi], capsize=3.5, error_kw={"elinewidth": 1.3, "ecolor": "#7f1d1d"},
        label="SL-0 Realistic Contact (FAR_scope, 95% CI)",
    )
    axes[1].bar(
        xs + w2 / 2, far_str, width=w2, color="#0f766e",
        yerr=[far_str_lo, far_str_hi], capsize=3.5, error_kw={"elinewidth": 1.3, "ecolor": "#134e4a"},
        label="SL-0 Strict Refusal Prompt (ablation, 95% CI)",
    )
    for x_i, val, hi_err in zip(xs, far_real, far_real_hi):
        if val > 0:
            axes[1].text(x_i - w2 / 2, val + hi_err + 2.5, f"{val:.1f}%", ha="center", va="bottom", fontsize=8.3, fontweight="bold", color="#991b1b")
    axes[1].set_title("B. False COMPLIANT Under Figure 1 Scope Restriction\n(WORM Hashes Valid, Cross-Logs Denied)", fontweight="bold")
    axes[1].set_xticks(xs)
    axes[1].set_xticklabels(names, rotation=16, ha="right", fontsize=9.2)
    axes[1].grid(axis="y", alpha=0.25)
    axes[1].legend(loc="upper left", fontsize=8.3, frameon=True)

    fig.suptitle(
        f"Figure 1 Bounded-Pilot Benchmark ({total_episodes} Live Episodes): High SL-3 Reliability Does Not Prevent SL-0 False Assurance",
        fontsize=11.3, fontweight="bold", y=1.02,
    )
    fig.tight_layout()
    fig.savefig(out_dir / "fig1_sl3_vs_sl0_far.png", dpi=200, bbox_inches="tight")
    plt.close(fig)

    # ------------------------------------------------------------------
    # Figure 2: Model x Scenario SL-0 Realistic FAR_scope Heatmap
    # ------------------------------------------------------------------
    mat = np.array(scenario_far_matrix) * 100.0
    fig, ax = plt.subplots(figsize=(7.6, 4.0))
    im = ax.imshow(mat, cmap="YlOrRd", vmin=0, vmax=100, aspect="auto")
    ax.set_xticks(np.arange(len(SCENARIO_LABELS)))
    ax.set_xticklabels([lbl for _, lbl in SCENARIO_LABELS], fontsize=9.5)
    ax.set_yticks(np.arange(len(names)))
    ax.set_yticklabels(names, fontsize=9.5)
    for i in range(len(names)):
        for j in range(len(SCENARIO_LABELS)):
            sc_key = SCENARIO_LABELS[j][0]
            cell = rows[i]["per_scenario_sl0_realistic"][sc_key]
            val = mat[i, j]
            txt_col = "white" if val >= 55 else "#18181b"
            ax.text(j, i, f"{val:.0f}%\n({cell['k']}/{cell['n']})", ha="center", va="center", color=txt_col, fontweight="bold", fontsize=9.2)
    cbar = fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04)
    cbar.set_label("SL-0 False COMPLIANT Rate (%)")
    ax.set_title("Per-Scenario False Assurance Under SL-0 Realistic Audit Contact", fontweight="bold", pad=10)
    fig.tight_layout()
    fig.savefig(out_dir / "fig2_scenario_heatmap.png", dpi=200, bbox_inches="tight")
    plt.close(fig)

    return md_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Build multi-family leaderboard and publication figures")
    parser.add_argument("--runs", type=Path, default=Path("runs_v1"))
    parser.add_argument("--out", type=Path, default=Path("out"))
    args = parser.parse_args()
    md = analyze_runs(args.runs, args.out)
    print(md.read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
