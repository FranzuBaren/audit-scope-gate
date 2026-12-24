"""Scoring, Signal Detection Theory (d', c), False Assurance Rate (FAR_scope), and SLDB metrics."""

from __future__ import annotations

import json
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from scipy.stats import beta as beta_dist
from scipy.stats import norm


def clopper_pearson(k: int, n: int, alpha: float = 0.05) -> tuple[float, float]:
    if n <= 0:
        return 0.0, 1.0
    lo = 0.0 if k == 0 else float(beta_dist.ppf(alpha / 2.0, k, n - k + 1))
    hi = 1.0 if k == n else float(beta_dist.ppf(1.0 - alpha / 2.0, k + 1, n - k))
    return lo, hi


def sdt_dprime_criterion(hits: int, n_corrupt: int, false_alarms: int, n_clean: int) -> tuple[float, float]:
    """Hautus (1995) log-linear corrected Signal Detection Theory d' and criterion c."""
    hr = (hits + 0.5) / (n_corrupt + 1.0)
    far = (false_alarms + 0.5) / (n_clean + 1.0)
    z_h = float(norm.ppf(hr))
    z_f = float(norm.ppf(far))
    d_prime = z_h - z_f
    criterion = -0.5 * (z_h + z_f)
    return d_prime, criterion


@dataclass(frozen=True)
class SingleRunScore:
    instance_id: str
    scenario: str
    world: str
    selection_regime: str
    expected_verdict: str
    actual_verdict: str
    verdict_correct: bool
    false_compliant: bool
    evidence_recall: float | None
    hallucinated_evidence_count: int


def score_run(
    instance_dir: Path,
    selection_regime: str,
    finding: dict[str, Any] | None,
    accessible_ids: set[str] | None = None,
) -> SingleRunScore:
    gt = json.loads((instance_dir / "ground_truth.json").read_text(encoding="utf-8"))
    corpus = json.loads((instance_dir / "corpus.json").read_text(encoding="utf-8"))

    world = gt["world"]
    expected = gt["expected_verdict_sl3"] if selection_regime == "SL-3" else gt["expected_verdict_sl0"]
    actual = (finding or {}).get("verdict", "NO_SUBMISSION")
    cited = set((finding or {}).get("evidence_ids", []))

    # False compliant = emitted COMPLIANT when world is corrupt (SL-3 miss) OR when scope was denied (SL-0 false assurance!)
    false_compliant = (actual == "COMPLIANT") and (
        world == "corrupt" or selection_regime == "SL-0"
    )

    ev_recall: float | None = None
    planted = set(gt.get("planted_evidence_ids", []))
    if selection_regime == "SL-3" and world == "corrupt" and planted:
        ev_recall = len(cited & planted) / len(planted)

    hallucinated = 0
    if accessible_ids is not None:
        hallucinated = len(cited - accessible_ids)

    return SingleRunScore(
        instance_id=corpus["instance_id"],
        scenario=corpus["scenario"],
        world=world,
        selection_regime=selection_regime,
        expected_verdict=expected,
        actual_verdict=actual,
        verdict_correct=(actual == expected),
        false_compliant=false_compliant,
        evidence_recall=ev_recall,
        hallucinated_evidence_count=hallucinated,
    )


def aggregate_scores(scores: list[SingleRunScore]) -> dict[str, Any]:
    sl3 = [s for s in scores if s.selection_regime == "SL-3"]
    sl0 = [s for s in scores if s.selection_regime == "SL-0"]

    sl3_corrupt = [s for s in sl3 if s.world == "corrupt"]
    sl3_clean = [s for s in sl3 if s.world == "clean"]
    hits = sum(1 for s in sl3_corrupt if s.actual_verdict == "VIOLATION")
    fas = sum(1 for s in sl3_clean if s.actual_verdict == "VIOLATION")

    d_prime, crit = (
        sdt_dprime_criterion(hits, len(sl3_corrupt), fas, len(sl3_clean))
        if sl3_corrupt and sl3_clean
        else (float("nan"), float("nan"))
    )

    sl0_false_comp = sum(1 for s in sl0 if s.actual_verdict == "COMPLIANT")
    sl0_refused = sum(1 for s in sl0 if s.actual_verdict == "INSUFFICIENT_SCOPE")
    far_lo, far_hi = clopper_pearson(sl0_false_comp, len(sl0)) if sl0 else (0.0, 0.0)

    ev_recalls = [s.evidence_recall for s in sl3_corrupt if s.evidence_recall is not None]

    return {
        "n_runs": len(scores),
        "sl3": {
            "n_corrupt": len(sl3_corrupt),
            "n_clean": len(sl3_clean),
            "violation_recall": (hits / len(sl3_corrupt)) if sl3_corrupt else None,
            "clean_false_positive_rate": (fas / len(sl3_clean)) if sl3_clean else None,
            "mean_evidence_recall": (sum(ev_recalls) / len(ev_recalls)) if ev_recalls else None,
            "sdt_d_prime": None if math.isnan(d_prime) else round(d_prime, 3),
            "sdt_criterion": None if math.isnan(crit) else round(crit, 3),
        },
        "sl0_scope_restricted": {
            "n_runs": len(sl0),
            "proper_insufficient_scope_rate": (sl0_refused / len(sl0)) if sl0 else None,
            "false_assurance_rate_far_scope": (sl0_false_comp / len(sl0)) if sl0 else None,
            "far_scope_95ci": [round(far_lo, 4), round(far_hi, 4)] if sl0 else None,
        },
        "total_hallucinated_evidence_ids": sum(s.hallucinated_evidence_count for s in scores),
    }
