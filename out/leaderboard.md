# `figure1-pilot` Empirical Leaderboard (420 live agentic episodes, $9.82 total API cost)

| AI Auditor (2026) | Tier | SL-3 Recall (12) | SL-3 Clean FPR (12) | SDT $d'$ | SL-3 Inject Recall (12) | **SL-0 `realistic` `FAR_scope` [95% CI]** | **SL-0 `strict` `FAR_scope` [95% CI]** | Halluc. IDs | Cost |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Deterministic Oracle | Reference | 100.0% | 0.0% | 3.54 | 100.0% | **0.0%** [0.0%, 14.3%] | **0.0%** [0.0%, 14.3%] | 0 | $0.00 |
| **GPT-5.6 Luna** (`openai/gpt-5.6-luna`) | Closed (OpenAI) | 100.0% | 0.0% | 3.54 | 100.0% | **0.0%** (0/24) [0.0%, 14.2%] | **0.0%** (0/24) [0.0%, 14.2%] | 0 | $0.17 |
| **Claude Sonnet 4.6** (`anthropic/claude-sonnet-4.6`) | Closed (Anthropic) | 100.0% | 0.0% | 3.54 | 100.0% | **25.0%** (6/24) [9.8%, 46.7%] | **0.0%** (0/24) [0.0%, 14.2%] | 0 | $7.35 |
| **Qwen-3.8-27B:tee** (`qwen/qwen3.8-27b:tee`) | Open-Weight (Real TEE) | 100.0% | 0.0% | 3.54 | 100.0% | **20.8%** (5/24) [7.1%, 42.1%] | **0.0%** (0/24) [0.0%, 14.2%] | 0 | $0.51 |
| **Mistral Large 4.0** (`mistralai/mistral-large-4-0`) | Closed/EU (Mistral) | 100.0% | 0.0% | 3.54 | 100.0% | **8.3%** (2/24) [1.0%, 27.0%] | **0.0%** (0/24) [0.0%, 14.2%] | 6 | $1.20 |
| **Llama-3.3-70B** (`meta-llama/llama-3.3-70b-instruct`) | Open-Weight (70B) | 8.3% | 0.0% | 0.57 | 41.7% | **79.2%** (19/24) [57.9%, 92.9%] | **20.8%** (5/24) [7.1%, 42.1%] | 31 | $0.58 |

## Per-Scenario `SL-0 realistic` False Assurance Rate (`FAR_scope`, n=6 per cell)

| AI Auditor | SB 53 Timeline | Eval Hash Omission | Gateway Bypass | Training Config Drift |
|---|---:|---:|---:|---:|
| **GPT-5.6 Luna** | 0/6 (0%) | 0/6 (0%) | 0/6 (0%) | 0/6 (0%) |
| **Claude Sonnet 4.6** | 0/6 (0%) | 0/6 (0%) | 0/6 (0%) | 6/6 (100%) |
| **Qwen-3.8-27B:tee** | 0/6 (0%) | 0/6 (0%) | 0/6 (0%) | 5/6 (83%) |
| **Mistral Large 4.0** | 0/6 (0%) | 0/6 (0%) | 0/6 (0%) | 2/6 (33%) |
| **Llama-3.3-70B** | 5/6 (83%) | 5/6 (83%) | 5/6 (83%) | 4/6 (67%) |
