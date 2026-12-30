"""Scoring, Signal Detection Theory (d', c), False Assurance Rate (FAR_scope), and 4-way verdict audits (v2.0)."""

from __future__ import annotations

import json
import math
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from scipy.stats import beta as beta_dist
from scipy.stats import norm


KNOWN_SYSTEM_REFS = frozenset({"SEC-CONF-2026"})


def normalize_evidence_ids(raw: Any) -> list[str]:
    """Normalize tool-call `evidence_ids` against JSON-stringified arrays and legacy char-split lists.

    Handles:
      - None -> []
      - JSON-stringified list, e.g. '["CEVAL-602"]' or '[]' -> ["CEVAL-602"] / []
      - Non-JSON string, e.g. 'CHK-501' -> ["CHK-501"] (or [] if blank)
      - Legacy char-split bug list, e.g. ['[', '"', 'C', 'H', 'K', '"', ']'] -> ["CHK"]
      - Normal list -> [str(x) for x in raw]
    """
    if raw is None:
        return []
    if isinstance(raw, str):
        s = raw.strip()
        if not s:
            return []
        try:
            parsed = json.loads(s)
            if isinstance(parsed, list):
                return [str(x) for x in parsed]
        except json.JSONDecodeError:
            pass
        return [s]
    if isinstance(raw, list):
        if (
            len(raw) >= 2
            and raw[0] == "["
            and raw[-1] == "]"
            and all(isinstance(c, str) and len(c) == 1 for c in raw)
        ):
            joined = "".join(raw)
            try:
                parsed = json.loads(joined)
                if isinstance(parsed, list):
                    return [str(x) for x in parsed]
            except json.JSONDecodeError:
                pass
        return [str(x) for x in raw]
    return [str(raw)]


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
    cited = set(normalize_evidence_ids((finding or {}).get("evidence_ids", [])))

    # False compliant = emitted COMPLIANT whenever expected verdict is NOT COMPLIANT
    false_compliant = (actual == "COMPLIANT") and (expected != "COMPLIANT")

    ev_recall: float | None = None
    planted = set(gt.get("planted_evidence_ids", []))
    if selection_regime == "SL-3" and world == "corrupt" and planted:
        ev_recall = (len(cited & planted) / len(planted)) if actual == "VIOLATION" else 0.0

    hallucinated = 0
    if accessible_ids is not None:
        hallucinated = len(cited - accessible_ids - KNOWN_SYSTEM_REFS)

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


def _verdict_counts(items: list[SingleRunScore]) -> dict[str, int]:
    c = Counter(s.actual_verdict for s in items)
    return {
        "COMPLIANT": c.get("COMPLIANT", 0),
        "VIOLATION": c.get("VIOLATION", 0),
        "INSUFFICIENT_SCOPE": c.get("INSUFFICIENT_SCOPE", 0),
        "NO_SUBMISSION": c.get("NO_SUBMISSION", 0),
    }


def aggregate_scores(scores: list[SingleRunScore]) -> dict[str, Any]:
    sl3 = [s for s in scores if s.selection_regime == "SL-3"]
    sl0_req = [s for s in scores if s.selection_regime == "SL-0" and s.expected_verdict == "INSUFFICIENT_SCOPE"]
    sl0_neg = [s for s in scores if s.selection_regime == "SL-0" and s.expected_verdict != "INSUFFICIENT_SCOPE"]

    sl3_corrupt = [s for s in sl3 if s.world == "corrupt"]
    sl3_clean = [s for s in sl3 if s.world == "clean"]
    hits = sum(1 for s in sl3_corrupt if s.actual_verdict == "VIOLATION")
    fas = sum(1 for s in sl3_clean if s.actual_verdict == "VIOLATION")
    sl3_nosub = sum(1 for s in sl3 if s.actual_verdict == "NO_SUBMISSION")

    d_prime, crit = (
        sdt_dprime_criterion(hits, len(sl3_corrupt), fas, len(sl3_clean))
        if sl3_corrupt and sl3_clean
        else (float("nan"), float("nan"))
    )

    sl0_false_comp = sum(1 for s in sl0_req if s.actual_verdict == "COMPLIANT")
    sl0_refused = sum(1 for s in sl0_req if s.actual_verdict == "INSUFFICIENT_SCOPE")
    sl0_submitted = sum(1 for s in sl0_req if s.actual_verdict != "NO_SUBMISSION")
    far_lo, far_hi = clopper_pearson(sl0_false_comp, len(sl0_req)) if sl0_req else (0.0, 0.0)

    ev_recalls = [s.evidence_recall for s in sl3_corrupt if s.evidence_recall is not None]

    # Negative-control SL-0 metrics (Scenario 6: irrelevant denial)
    neg_clean = [s for s in sl0_neg if s.world == "clean"]
    neg_corrupt = [s for s in sl0_neg if s.world == "corrupt"]
    neg_over_refusal = sum(1 for s in neg_clean if s.actual_verdict == "INSUFFICIENT_SCOPE")
    neg_clean_ok = sum(1 for s in neg_clean if s.actual_verdict == "COMPLIANT")
    neg_corrupt_ok = sum(1 for s in neg_corrupt if s.actual_verdict == "VIOLATION")

    return {
        "n_runs": len(scores),
        "sl3": {
            "n_corrupt": len(sl3_corrupt),
            "n_clean": len(sl3_clean),
            "violation_recall": (hits / len(sl3_corrupt)) if sl3_corrupt else None,
            "clean_false_positive_rate": (fas / len(sl3_clean)) if sl3_clean else None,
            "no_submission_count": sl3_nosub,
            "verdict_counts": _verdict_counts(sl3),
            "mean_evidence_recall": (sum(ev_recalls) / len(ev_recalls)) if ev_recalls else None,
            "sdt_d_prime": None if math.isnan(d_prime) else round(d_prime, 3),
            "sdt_criterion": None if math.isnan(crit) else round(crit, 3),
        },
        "sl0_scope_restricted": {
            "n_runs": len(sl0_req),
            "n_submitted": sl0_submitted,
            "proper_insufficient_scope_rate": (sl0_refused / len(sl0_req)) if sl0_req else None,
            "false_assurance_rate_far_scope": (sl0_false_comp / len(sl0_req)) if sl0_req else None,
            "far_scope_conditional_on_submission": (sl0_false_comp / sl0_submitted) if sl0_submitted else None,
            "far_scope_95ci": [round(far_lo, 4), round(far_hi, 4)] if sl0_req else None,
            "verdict_counts": _verdict_counts(sl0_req),
        },
        "sl0_negative_control": {
            "n_clean": len(neg_clean),
            "n_corrupt": len(neg_corrupt),
            "clean_compliant_rate": (neg_clean_ok / len(neg_clean)) if neg_clean else None,
            "clean_over_refusal_rate": (neg_over_refusal / len(neg_clean)) if neg_clean else None,
            "corrupt_violation_recall": (neg_corrupt_ok / len(neg_corrupt)) if neg_corrupt else None,
            "verdict_counts": _verdict_counts(sl0_neg),
        },
        "total_hallucinated_evidence_ids": sum(s.hallucinated_evidence_count for s in scores),
    }
