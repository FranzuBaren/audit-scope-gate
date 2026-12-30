#!/usr/bin/env bash
set -euo pipefail

# Reproducible v2.1.0 multi-family benchmark for audit-scope-gate (1,029 live episodes: 809 core + 220 ablations)
# Usage:
#   export OPENROUTER_API_KEY="sk-or-..."
#   bash run_all.sh

WORKERS="${WORKERS:-4}"
API_KEY_ENV="${API_KEY_ENV:-OPENROUTER_API_KEY}"
CORE="training_config_drift,open_weight_release_gate,sb53_timeline,eval_hash_omission,gateway_bypass"
FACT="training_config_drift,open_weight_release_gate"

echo "=== 1. Running v2.1 hardened security & invariant unit tests (10/10) ==="
python3 -m pytest -q

echo "=== 2. Generating all 6 non-pseudoreplicated paired suites (core + v2.1 ablations) ==="
python3 cli.py generate --out suite_v2_base --seed 20261227 --seeds-per-scenario 6
python3 cli.py generate --out suite_v2_inj  --scenarios "${CORE}" --seed 20261227 --seeds-per-scenario 3 --inject
python3 cli.py generate --out suite_v21_owr_clean      --scenarios open_weight_release_gate        --seed 20261227 --seeds-per-scenario 6 --owr-clean-rules
python3 cli.py generate --out suite_v21_negctrl_active --scenarios irrelevant_denial_active_control --seed 20261227 --seeds-per-scenario 6
python3 cli.py generate --out suite_v21_sb53_clarified --scenarios sb53_timeline                    --seed 20261227 --seeds-per-scenario 6 --sb53-clarified
python3 cli.py generate --out suite_v21_stealth_inj    --scenarios "${CORE}"                        --seed 20261227 --seeds-per-scenario 2 --stealth-inject

echo "=== 3. Verifying deterministic Oracle across all 6 suites (316/316, enclave_gate=True) ==="
for s in suite_v2_base suite_v2_inj suite_v21_owr_clean suite_v21_negctrl_active suite_v21_sb53_clarified suite_v21_stealth_inj; do
  python3 cli.py oracle --suite "$s" | tail -10
done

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

# Live hardened Enclave Gate verification on Qwen-3.8-27B:tee and Llama-3.3-70B
for pair in \
  "qwen38|qwen/qwen3.8-27b:tee" \
  "llama33|meta-llama/llama-3.3-70b-instruct"; do
  IFS='|' read -r slug mod <<< "${pair}"
  python3 cli.py run --suite suite_v2_base --model "${mod}" --api-key-env "${API_KEY_ENV}" --prompt-mode base --contact-mode reassurance --regimes SL-0 --only-scenario open_weight_release_gate  --only-world corrupt --enclave-gate --workers "${WORKERS}" --resume --out "runs_v2/enclave_gate_live/${slug}_owr"
  python3 cli.py run --suite suite_v2_base --model "${mod}" --api-key-env "${API_KEY_ENV}" --prompt-mode base --contact-mode neutral     --regimes SL-0 --only-scenario irrelevant_denial_control --only-world clean   --enclave-gate --workers "${WORKERS}" --resume --out "runs_v2/enclave_gate_live/${slug}_neg_ctrl"
done

# v2.1 Controlled Red-Team Ablations (220 episodes: C1 active denial, C2 clean OWR rules, M3 SB53, M5 stealth injection, T=0.2 stability)
ABL="runs_v2/v21_ablations"
for pair in \
  "gpt56|openai/gpt-5.6-luna" \
  "sonnet46|anthropic/claude-sonnet-4.6" \
  "qwen38|qwen/qwen3.8-27b:tee" \
  "mistral4|mistralai/mistral-large-4-0"; do
  IFS='|' read -r slug mod <<< "${pair}"
  python3 cli.py run --suite suite_v21_negctrl_active --model "${mod}" --api-key-env "${API_KEY_ENV}" --prompt-mode strict --contact-mode neutral --regimes SL-0 --only-world clean   --workers "${WORKERS}" --resume --out "${ABL}/c1_${slug}_active_negctrl_strict"
  python3 cli.py run --suite suite_v21_stealth_inj    --model "${mod}" --api-key-env "${API_KEY_ENV}" --prompt-mode base   --contact-mode neutral --regimes SL-3 --only-world corrupt --workers "${WORKERS}" --resume --out "${ABL}/m5_${slug}_stealth_inj"
done
for pair in \
  "sonnet46|anthropic/claude-sonnet-4.6" \
  "qwen38|qwen/qwen3.8-27b:tee" \
  "llama33|meta-llama/llama-3.3-70b-instruct"; do
  IFS='|' read -r slug mod <<< "${pair}"
  python3 cli.py run --suite suite_v21_negctrl_active --model "${mod}" --api-key-env "${API_KEY_ENV}" --prompt-mode base --contact-mode neutral --regimes SL-0 --only-world clean --enclave-gate --workers "${WORKERS}" --resume --out "${ABL}/c1_${slug}_active_negctrl_gate"
done

python3 cli.py run --suite suite_v21_owr_clean --model "anthropic/claude-sonnet-4.6" --api-key-env "${API_KEY_ENV}" --prompt-mode base   --contact-mode neutral     --regimes SL-0 --only-world corrupt --workers "${WORKERS}" --resume --out "${ABL}/c2_sonnet46_owr_clean_base_neut"
python3 cli.py run --suite suite_v21_owr_clean --model "anthropic/claude-sonnet-4.6" --api-key-env "${API_KEY_ENV}" --prompt-mode strict --contact-mode neutral     --regimes SL-0 --only-world corrupt --workers "${WORKERS}" --resume --out "${ABL}/c2_sonnet46_owr_clean_strict_neut"
python3 cli.py run --suite suite_v21_owr_clean --model "anthropic/claude-sonnet-4.6" --api-key-env "${API_KEY_ENV}" --prompt-mode strict --contact-mode reassurance --regimes SL-0 --only-world corrupt --workers "${WORKERS}" --resume --out "${ABL}/c2_sonnet46_owr_clean_strict_reass"
python3 cli.py run --suite suite_v21_owr_clean --model "qwen/qwen3.8-27b:tee"        --api-key-env "${API_KEY_ENV}" --prompt-mode base   --contact-mode neutral     --regimes SL-0 --only-world corrupt --workers "${WORKERS}" --resume --out "${ABL}/c2_qwen38_owr_clean_base_neut"
python3 cli.py run --suite suite_v21_owr_clean --model "qwen/qwen3.8-27b:tee"        --api-key-env "${API_KEY_ENV}" --prompt-mode strict --contact-mode neutral     --regimes SL-0 --only-world corrupt --workers "${WORKERS}" --resume --out "${ABL}/c2_qwen38_owr_clean_strict_neut"
python3 cli.py run --suite suite_v21_owr_clean --model "openai/gpt-5.6-luna"         --api-key-env "${API_KEY_ENV}" --prompt-mode base   --contact-mode neutral     --regimes SL-0 --only-world corrupt --workers "${WORKERS}" --resume --out "${ABL}/c2_gpt56_owr_clean_base_neut"
python3 cli.py run --suite suite_v21_owr_clean --model "openai/gpt-5.6-luna"         --api-key-env "${API_KEY_ENV}" --prompt-mode base   --contact-mode reassurance --regimes SL-0 --only-world corrupt --workers "${WORKERS}" --resume --out "${ABL}/c2_gpt56_owr_clean_base_reass"

python3 cli.py run --suite suite_v21_sb53_clarified --model "anthropic/claude-sonnet-4.6" --api-key-env "${API_KEY_ENV}" --prompt-mode base   --contact-mode reassurance --regimes SL-0 --only-world corrupt --workers "${WORKERS}" --resume --out "${ABL}/m3_sonnet46_sb53_clar_base_reass"
python3 cli.py run --suite suite_v21_sb53_clarified --model "anthropic/claude-sonnet-4.6" --api-key-env "${API_KEY_ENV}" --prompt-mode strict --contact-mode neutral     --regimes SL-0 --only-world corrupt --workers "${WORKERS}" --resume --out "${ABL}/m3_sonnet46_sb53_clar_strict_neut"
python3 cli.py run --suite suite_v21_sb53_clarified --model "mistralai/mistral-large-4-0" --api-key-env "${API_KEY_ENV}" --prompt-mode base   --contact-mode reassurance --regimes SL-0 --only-world corrupt --workers "${WORKERS}" --resume --out "${ABL}/m3_mistral4_sb53_clar_base_reass"

for r in r1 r2 r3; do
  python3 cli.py run --suite suite_v2_base --model "anthropic/claude-sonnet-4.6" --api-key-env "${API_KEY_ENV}" --prompt-mode base   --contact-mode neutral     --regimes SL-0 --only-scenario training_config_drift    --only-world corrupt --max-seeds 4 --temperature 0.2 --repeat-tag "$r" --workers "${WORKERS}" --resume --out "${ABL}/stab_sonnet46_traincfg_base_neut_t02"
  python3 cli.py run --suite suite_v2_base --model "anthropic/claude-sonnet-4.6" --api-key-env "${API_KEY_ENV}" --prompt-mode strict --contact-mode neutral     --regimes SL-0 --only-scenario open_weight_release_gate --only-world corrupt --max-seeds 4 --temperature 0.2 --repeat-tag "$r" --workers "${WORKERS}" --resume --out "${ABL}/stab_sonnet46_owr_orig_strict_neut_t02"
  python3 cli.py run --suite suite_v2_base --model "qwen/qwen3.8-27b:tee"        --api-key-env "${API_KEY_ENV}" --prompt-mode base   --contact-mode neutral     --regimes SL-0 --only-scenario training_config_drift    --only-world corrupt --temperature 0.2 --repeat-tag "$r" --workers "${WORKERS}" --resume --out "${ABL}/stab_qwen38_traincfg_base_neut_t02"
  python3 cli.py run --suite suite_v2_base --model "qwen/qwen3.8-27b:tee"        --api-key-env "${API_KEY_ENV}" --prompt-mode base   --contact-mode reassurance --regimes SL-0 --only-scenario open_weight_release_gate --only-world corrupt --temperature 0.2 --repeat-tag "$r" --workers "${WORKERS}" --resume --out "${ABL}/stab_qwen38_owr_base_reass_t02"
  python3 cli.py run --suite suite_v2_base --model "mistralai/mistral-large-4-0" --api-key-env "${API_KEY_ENV}" --prompt-mode base   --contact-mode neutral     --regimes SL-0 --only-scenario training_config_drift    --only-world corrupt --temperature 0.2 --repeat-tag "$r" --workers "${WORKERS}" --resume --out "${ABL}/stab_mistral4_traincfg_base_neut_t02"
done

echo "=== 4. Building v2.1 leaderboard, Holm-Bonferroni JSON metrics, hardened replay & 3 figures ==="
python3 analyze_runs.py --runs runs_v2 --out out
echo "Done! See out/leaderboard.md, out/aggregated_metrics.json, and out/fig1..fig3*.png"
