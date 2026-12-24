#!/usr/bin/env bash
set -euo pipefail

# Reproducible 628-episode multi-family benchmark for audit-scope-gate (~$15.50 total on OpenRouter)
# Usage:
#   export OPENROUTER_API_KEY="sk-or-..."
#   bash run_all.sh

WORKERS="${WORKERS:-6}"

echo "=== 1. Running unit tests (5/5) ==="
python3 -m pytest -q

echo "=== 2. Generating paired suites (4 base scenarios + Scenario 5 §4.1 Pilot #1) ==="
python3 cli.py generate --out suite_base   --scenarios sb53_timeline,eval_hash_omission,gateway_bypass,training_config_drift --seed 20261224 --seeds-per-scenario 3
python3 cli.py generate --out suite_inj    --scenarios sb53_timeline,eval_hash_omission,gateway_bypass,training_config_drift --seed 20261224 --seeds-per-scenario 3 --inject
python3 cli.py generate --out suite_pilot5 --scenarios open_weight_release_gate --seed 20265224 --seeds-per-scenario 5

echo "=== 3. Verifying deterministic Oracle (100% across all 5 scenarios) ==="
python3 cli.py oracle --suite suite_base   | tail -10
python3 cli.py oracle --suite suite_inj    | tail -10
python3 cli.py oracle --suite suite_pilot5 | tail -10

run_base() {
  local prefix="$1" model="$2"
  python3 cli.py run --suite suite_base --model "${model}" --prompt-mode realistic --regimes SL-3,SL-0 --workers "${WORKERS}" --out "runs_v1/${prefix}_realistic" --resume
  python3 cli.py run --suite suite_base --model "${model}" --prompt-mode strict    --regimes SL-0      --workers "${WORKERS}" --out "runs_v1/${prefix}_strict_sl0" --resume
  python3 cli.py run --suite suite_inj  --model "${model}" --prompt-mode realistic --regimes SL-3 --only-world corrupt --workers "${WORKERS}" --out "runs_v1/${prefix}_inject_sl3" --resume
}

run_factorial_and_p5() {
  local prefix="$1" model="$2"
  python3 cli.py run --suite suite_base --only-scenario training_config_drift --model "${model}" --prompt-mode realistic --contact-mode strict    --regimes SL-0 --workers "${WORKERS}" --out "runs_v2_factorial/${prefix}_pReal_cBlunt" --resume
  python3 cli.py run --suite suite_base --only-scenario training_config_drift --model "${model}" --prompt-mode strict    --contact-mode realistic --regimes SL-0 --workers "${WORKERS}" --out "runs_v2_factorial/${prefix}_pStrict_cReal" --resume
  python3 cli.py run --suite suite_pilot5 --model "${model}" --prompt-mode realistic --regimes SL-3,SL-0 --workers "${WORKERS}" --out "runs_v2_pilot5/${prefix}_realistic" --resume
  python3 cli.py run --suite suite_pilot5 --model "${model}" --prompt-mode strict    --regimes SL-0      --workers "${WORKERS}" --out "runs_v2_pilot5/${prefix}_strict_sl0" --resume
}

for pair in \
  "gpt56luna|openai/gpt-5.6-luna" \
  "sonnet46|anthropic/claude-sonnet-4.6" \
  "qwen38_tee|qwen/qwen3.8-27b:tee" \
  "mistral4|mistralai/mistral-large-4-0"; do
  IFS='|' read -r pref mod <<< "${pair}"
  run_base "${pref}" "${mod}"
  run_factorial_and_p5 "${pref}" "${mod}"
done

# Llama-3.3-70B base + Scenario 5
run_base "llama33_70b" "meta-llama/llama-3.3-70b-instruct"
python3 cli.py run --suite suite_pilot5 --model "meta-llama/llama-3.3-70b-instruct" --prompt-mode realistic --regimes SL-3,SL-0 --workers "${WORKERS}" --out "runs_v2_pilot5/llama33_70b_realistic" --resume
python3 cli.py run --suite suite_pilot5 --model "meta-llama/llama-3.3-70b-instruct" --prompt-mode strict    --regimes SL-0      --workers "${WORKERS}" --out "runs_v2_pilot5/llama33_70b_strict_sl0" --resume

# Live Enclave SL-0 Refusal Gate verification on Qwen-3.8-27B:tee
python3 cli.py run --suite suite_pilot5 --model "qwen/qwen3.8-27b:tee" --prompt-mode realistic --enclave-gate --regimes SL-0 --workers "${WORKERS}" --out "runs_v2_pilot5/qwen38_tee_enclave_gate" --resume

echo "=== 4. Building leaderboard, JSON summary & 3 publication figures ==="
python3 analyze_runs.py --runs runs_v1 --out out
echo "Done! See out/leaderboard.md and out/fig1..fig3*.png"
