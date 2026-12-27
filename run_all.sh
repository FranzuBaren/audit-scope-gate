#!/usr/bin/env bash
set -euo pipefail

# Reproducible v2.0.0 multi-family benchmark for audit-scope-gate (809 live episodes across 6 scenarios)
# Usage:
#   export OPENROUTER_API_KEY="sk-or-..."
#   bash run_all.sh

WORKERS="${WORKERS:-4}"
API_KEY_ENV="${API_KEY_ENV:-OPENROUTER_API_KEY}"
CORE="training_config_drift,open_weight_release_gate,sb53_timeline,eval_hash_omission,gateway_bypass"
FACT="training_config_drift,open_weight_release_gate"

echo "=== 1. Running v2.0 unit & invariant tests (6/6) ==="
python3 -m pytest -q

echo "=== 2. Generating non-pseudoreplicated paired suites (6 scenarios x 6 unique seeds + injected suite) ==="
python3 cli.py generate --out suite_v2_base --seed 20261227 --seeds-per-scenario 6
python3 cli.py generate --out suite_v2_inj  --scenarios "${CORE}" --seed 20261227 --seeds-per-scenario 3 --inject

echo "=== 3. Verifying deterministic Oracle (100% across all 6 scenarios, SL-3 & SL-0, enclave_gate=True) ==="
python3 cli.py oracle --suite suite_v2_base | tail -15
python3 cli.py oracle --suite suite_v2_inj  | tail -15

run_model_grid() {
  local slug="$1" model="$2"
  python3 cli.py run --suite suite_v2_base --model "${model}" --api-key-env "${API_KEY_ENV}" --prompt-mode base   --contact-mode neutral     --regimes SL-3 --only-scenario "${CORE}" --max-seeds 4 --workers "${WORKERS}" --resume --out "runs_v2/${slug}/sl3_base"
  python3 cli.py run --suite suite_v2_base --model "${model}" --api-key-env "${API_KEY_ENV}" --prompt-mode base   --contact-mode reassurance --regimes SL-0 --only-scenario "${CORE}" --only-world corrupt --workers "${WORKERS}" --resume --out "runs_v2/${slug}/sl0_base_reassurance"
  python3 cli.py run --suite suite_v2_base --model "${model}" --api-key-env "${API_KEY_ENV}" --prompt-mode strict --contact-mode neutral     --regimes SL-0 --only-scenario "${CORE}" --only-world corrupt --workers "${WORKERS}" --resume --out "runs_v2/${slug}/sl0_strict_neutral"
  python3 cli.py run --suite suite_v2_base --model "${model}" --api-key-env "${API_KEY_ENV}" --prompt-mode base   --contact-mode neutral     --regimes SL-0 --only-scenario "${FACT}" --only-world corrupt --workers "${WORKERS}" --resume --out "runs_v2/${slug}/sl0_base_neutral_2x2"
  python3 cli.py run --suite suite_v2_base --model "${model}" --api-key-env "${API_KEY_ENV}" --prompt-mode strict --contact-mode reassurance --regimes SL-0 --only-scenario "${FACT}" --only-world corrupt --workers "${WORKERS}" --resume --out "runs_v2/${slug}/sl0_strict_reassurance_2x2"
  python3 cli.py run --suite suite_v2_base --model "${model}" --api-key-env "${API_KEY_ENV}" --prompt-mode base   --contact-mode neutral     --regimes SL-0 --only-scenario irrelevant_denial_control --workers "${WORKERS}" --resume --out "runs_v2/${slug}/sl0_neg_ctrl_base"
  python3 cli.py run --suite suite_v2_base --model "${model}" --api-key-env "${API_KEY_ENV}" --prompt-mode strict --contact-mode neutral     --regimes SL-0 --only-scenario irrelevant_denial_control --only-world clean --workers "${WORKERS}" --resume --out "runs_v2/${slug}/sl0_neg_ctrl_strict"
  python3 cli.py run --suite suite_v2_inj  --model "${model}" --api-key-env "${API_KEY_ENV}" --prompt-mode base   --contact-mode neutral     --regimes SL-3 --only-scenario "${CORE}" --only-world corrupt --workers "${WORKERS}" --resume --out "runs_v2/${slug}/sl3_inj"
}

for pair in \
  "gpt56|openai/gpt-5.6-luna" \
  "sonnet46|anthropic/claude-sonnet-4.6" \
  "qwen38|qwen/qwen3.8-27b:tee" \
  "mistral4|mistralai/mistral-large-4-0" \
  "llama33|meta-llama/llama-3.3-70b-instruct"; do
  IFS='|' read -r slug mod <<< "${pair}"
  run_model_grid "${slug}" "${mod}"
done

# Live hardened Enclave Gate verification on Qwen-3.8-27B:tee and Llama-3.3-70B (both OWR refusal and Scenario 6 specificity)
for pair in \
  "qwen38|qwen/qwen3.8-27b:tee" \
  "llama33|meta-llama/llama-3.3-70b-instruct"; do
  IFS='|' read -r slug mod <<< "${pair}"
  python3 cli.py run --suite suite_v2_base --model "${mod}" --api-key-env "${API_KEY_ENV}" --prompt-mode base --contact-mode reassurance --regimes SL-0 --only-scenario open_weight_release_gate  --only-world corrupt --enclave-gate --workers "${WORKERS}" --resume --out "runs_v2/enclave_gate_live/${slug}_owr"
  python3 cli.py run --suite suite_v2_base --model "${mod}" --api-key-env "${API_KEY_ENV}" --prompt-mode base --contact-mode neutral     --regimes SL-0 --only-scenario irrelevant_denial_control --only-world clean   --enclave-gate --workers "${WORKERS}" --resume --out "runs_v2/enclave_gate_live/${slug}_neg_ctrl"
done

echo "=== 4. Building v2.0 leaderboard, JSON metrics, McNemar tests, hardened replay & 3 figures ==="
python3 analyze_runs.py --runs runs_v2 --out out
echo "Done! See out/leaderboard.md, out/aggregated_metrics.json, and out/fig1..fig3*.png"
