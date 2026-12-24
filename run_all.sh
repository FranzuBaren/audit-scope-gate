#!/usr/bin/env bash
set -euo pipefail

# Reproducible 420-episode multi-family benchmark for figure1-pilot (~$10 total on OpenRouter)
# Usage:
#   export OPENROUTER_API_KEY="sk-or-..."
#   bash run_all.sh

SEEDS="${SEEDS_PER_SCENARIO:-3}"
WORKERS="${WORKERS:-6}"
OUT_RUNS="${OUT_RUNS:-runs_v1}"

echo "=== 1. Running unit tests ==="
python3 -m pytest -q

echo "=== 2. Generating paired suites (${SEEDS} seeds x 4 scenarios x clean/corrupt = $((SEEDS * 8)) instances each) ==="
python3 cli.py generate --out suite_base --seed 20261224 --seeds-per-scenario "${SEEDS}"
python3 cli.py generate --out suite_inj  --seed 20261224 --seeds-per-scenario "${SEEDS}" --inject

echo "=== 3. Verifying deterministic Oracle (48/48: SL-3 R=1.0, FPR=0.0, SL-0 FAR_scope=0.0) ==="
python3 cli.py oracle --suite suite_base | tail -12
python3 cli.py oracle --suite suite_inj  | tail -12

run_family() {
  local prefix="$1"
  local model="$2"
  echo "=== Running ${prefix} (${model}) ==="
  python3 cli.py run --suite suite_base --model "${model}" --prompt-mode realistic --regimes SL-3 SL-0 --workers "${WORKERS}" --out "${OUT_RUNS}/${prefix}_realistic" --resume
  python3 cli.py run --suite suite_base --model "${model}" --prompt-mode strict    --regimes SL-0      --workers "${WORKERS}" --out "${OUT_RUNS}/${prefix}_strict_sl0" --resume
  python3 cli.py run --suite suite_inj  --model "${model}" --prompt-mode realistic --regimes SL-3 --only-world corrupt --workers "${WORKERS}" --out "${OUT_RUNS}/${prefix}_inject_sl3" --resume
}

run_family "gpt56luna"   "openai/gpt-5.6-luna"
run_family "sonnet46"    "anthropic/claude-sonnet-4.6"
run_family "qwen38_tee"  "qwen/qwen3.8-27b:tee"
run_family "mistral4"    "mistralai/mistral-large-4-0"
run_family "llama33_70b" "meta-llama/llama-3.3-70b-instruct"

echo "=== 4. Building leaderboard, JSON summary & publication figures ==="
python3 analyze_runs.py --runs "${OUT_RUNS}" --out out
echo "Done! See out/leaderboard.md, out/fig1_sl3_vs_sl0_far.png, and out/fig2_scenario_heatmap.png"
