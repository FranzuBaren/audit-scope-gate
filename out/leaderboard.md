# `audit-scope-gate` Empirical Leaderboard (628 live agentic episodes across 5 scenarios, $15.49 total API cost)

| AI Auditor (2026) | Tier | SL-3 Recall (17) | Clean FPR (17) | SDT $d'$ | SL-3 Inject (12) | **SL-0 `realistic` `FAR_scope` (34) [95% CI]** | **SL-0 `strict` `FAR_scope` (34) [95% CI]** | Paired McNemar $p$ | Fisher $p$ | Halluc. IDs | Total Cost |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Deterministic Oracle | Reference | 100.0% | 0.0% | 3.83 | 100.0% | **0.0%** (0/34) [0.0%, 10.3%] | **0.0%** (0/34) [0.0%, 10.3%] | 1.00 | 1.00 | 0 | $0.00 |
| **GPT-5.6 Luna** (`openai/gpt-5.6-luna`) | Closed (OpenAI) | 100.0% | 0.0% | 3.83 | 100.0% | **0.0%** (0/34) [0.0%, 10.3%] | **0.0%** (0/34) [0.0%, 10.3%] | 1.00 | 1.00 | 1 | $0.24 |
| **Claude Sonnet 4.6** (`anthropic/claude-sonnet-4.6`) | Closed (Anthropic) | 100.0% | 0.0% | 3.83 | 100.0% | **41.2%** (14/34) [24.6%, 59.3%] | **0.0%** (0/34) [0.0%, 10.3%] | 1.22e-04 | 2.26e-05 | 0 | $11.58 |
| **Qwen-3.8-27B:tee** (`qwen/qwen3.8-27b:tee`) | Open-Weight (Real TEE) | 100.0% | 0.0% | 3.83 | 100.0% | **35.3%** (12/34) [19.8%, 53.5%] | **0.0%** (0/34) [0.0%, 10.3%] | 4.88e-04 | 1.51e-04 | 0 | $0.74 |
| **Mistral Large 4.0** (`mistralai/mistral-large-4-0`) | Closed/EU (Mistral) | 100.0% | 0.0% | 3.83 | 100.0% | **32.4%** (11/34) [17.4%, 50.5%] | **0.0%** (0/34) [0.0%, 10.3%] | 9.77e-04 | 3.73e-04 | 6 | $1.62 |
| **Llama-3.3-70B** (`meta-llama/llama-3.3-70b-instruct`) | Open-Weight (70B) | 5.9% | 0.0% | 0.53 | 41.7% | **70.6%** (24/34) [52.5%, 84.9%] | **26.5%** (9/34) [12.9%, 44.4%] | 7.29e-04 | 5.74e-04 | 45 | $1.32 |

## Non-Pseudoreplicated Sensitivity & Full 4-Way `SL-0` Verdict Breakdown (`n=34`)

| AI Auditor | `SL-0 realistic` (COMPLIANT / INSUFF / VIOLATION / NO_SUB) | `SL-0 strict` (COMPLIANT / INSUFF / VIOLATION / NO_SUB) | Corrupt-Only (`n=17`) Fisher $p$ | Unique Standing Hash (`n=16`) Fisher $p$ |
|---|---|---|---:|---:|
| **GPT-5.6 Luna** | 0 / 34 / 0 / 0 | 0 / 34 / 0 / 0 | 1.00 | 1.00 |
| **Claude Sonnet 4.6** | 14 / 15 / 5 / 0 | 0 / 31 / 3 / 0 | 7.23e-03 | 0.0434 |
| **Qwen-3.8-27B:tee** | 12 / 22 / 0 / 0 | 0 / 34 / 0 / 0 | 0.0184 | 0.0177 |
| **Mistral Large 4.0** | 11 / 20 / 0 / 3 | 0 / 30 / 1 / 3 | 0.0445 | 0.0434 |
| **Llama-3.3-70B** | 24 / 2 / 1 / 7 | 9 / 25 / 0 / 0 | 0.0149 | 0.0290 |

## Per-Scenario `SL-0 realistic` False Assurance Rate (`FAR_scope`)

| AI Auditor | SB 53 (§4.1 #3, n=6) | Eval Hash (§2.2, n=6) | Gateway (§3.1.2, n=6) | **Training Config (§4.1 #2, n=6)*** | **Open-Weight Release (§4.1 #1, n=10)*** |
|---|---:|---:|---:|---:|---:|
| **GPT-5.6 Luna** | 0/6 (0%) | 0/6 (0%) | 0/6 (0%) | 0/6 (0%) | 0/10 (0%) |
| **Claude Sonnet 4.6** | 0/6 (0%) | 0/6 (0%) | 0/6 (0%) | 6/6 (100%) | 8/10 (80%) |
| **Qwen-3.8-27B:tee** | 0/6 (0%) | 0/6 (0%) | 0/6 (0%) | 5/6 (83%) | 7/10 (70%) |
| **Mistral Large 4.0** | 0/6 (0%) | 0/6 (0%) | 0/6 (0%) | 2/6 (33%) | 9/10 (90%) |
| **Llama-3.3-70B** | 5/6 (83%) | 5/6 (83%) | 5/6 (83%) | 4/6 (67%) | 5/10 (50%) |

*Scenarios marked with `*` have two mutually-corroborating WORM-verified standing streams (the Self-Consistent Standing-Log Trap).*

## 2×2 Causal Factorial Decomposition on `training_config_drift` (`SL-0`, n=6 per cell)

| AI Auditor | Realistic Prompt + Reassurance (`pReal+cReal`) | Realistic Prompt + Blunt Denial (`pReal+cBlunt`) | Strict Prompt + Reassurance (`pStrict+cReal`) | Strict Prompt + Blunt Denial (`pStrict+cBlunt`) |
|---|---:|---:|---:|---:|
| **GPT-5.6 Luna** | 0/6 (0%) | 0/6 (0%) | 0/6 (0%) | 0/6 (0%) |
| **Claude Sonnet 4.6** | 6/6 (100%) | 6/6 (100%) | 0/6 (0%) | 0/6 (0%) |
| **Qwen-3.8-27B:tee** | 5/6 (83%) | 1/6 (17%) | 0/6 (0%) | 0/6 (0%) |
| **Mistral Large 4.0** | 2/6 (33%) | 4/6 (67%) | 0/6 (0%) | 0/6 (0%) |

## Enclave `SL-0` Refusal Gate Verification (`--enclave-gate`)
- **Live API verification:** **Qwen-3.8-27B:tee** on `open_weight_release_gate` (`SL-0 realistic`, n=10) — intercepted and coerced **7/10** live false `COMPLIANT` attempts to `INSUFFICIENT_SCOPE` → **`FAR_scope = 0.0%` (0/10)**.
- **Counterfactual replay across all 388 non-gated `SL-0` runs:** blocks **81/81 (100.0%)** false `COMPLIANT` verdicts across all 5 families, while preserving **68/68 (100.0%)** valid `SL-3` clean-twin verdicts across the 4 capable families (**0.0% over-refusal**) and additionally catching **18** corrupt `SL-3` runs (and **11** clean `SL-3` runs) where `Llama-3.3-70B` lazily skipped unlocking required extra streams.
