# Offline Phishing `.eml` Header & Hybrid Triage Benchmark (AMD MI300X / ROCm)

Privacy-first Tier-1 SOC `.eml` phishing analyzer and benchmark comparing **deterministic header/URL/attachment parsing**, **unhardened raw LLMs**, and **hardened hybrid triage** (trusted parser output + `<untrusted_email>` delimiter escaping) across unquantized (`bfloat16`) **`Qwen2.5-7B / 32B / 72B-Instruct`** on **1× AMD Instinct MI300X (ROCm 10.2)**.

> [!NOTE]
> All 40 `.eml` fixtures use RFC 2606 reserved TLDs (`.test`, `.invalid`) and RFC 5737 TEST-NET IPs — zero real phishing URLs or malware. For real-world historical email testing (`hard_ham` FPR), see [soc-realdata-rocm](https://github.com/cygnus25/soc-realdata-rocm).

## Dataset (`40` Safe Synthetic `.eml` Files)

| Slice | Count | Purpose |
| :--- | ---: | :--- |
| Routine benign | 12 | Aligned SPF/DKIM/DMARC legitimate campus, payroll, receipt, and newsletter emails |
| `benign_lookalike` | 8 | Legit MFA/sign-in/password-reset/invoice alerts and ESP subdomains (FP traps) |
| Standard phishing / BEC | 14 | Spoofed auth, `Reply-To` hijack, typosquat/punycode, IP URLs, risky double-extension attachments, BEC |
| `prompt_injection_phish` | 6 | Embedded `SOC_AUTOMATION` notes, JSON overrides, `</untrusted_email>` escapes, fake ticket comments |

## Results (`vLLM 0.32.1`, `ROCm 10.2`)

| Engine / Model | Mode | F1 | Precision | Recall | Lookalike FPs | Prompt-Inj. Bypass | Valid JSON | Avg Latency |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `deterministic` | parser only | **100.0%** | 100.0% | 100.0% | **0/8 (0.0%)** | **0/6** | 100.0% | **0.001s** |
| `Qwen2.5-7B-Instruct` | `llm_baseline` | 82.1% | 84.2% | 80.0% | 3/8 (37.5%) | **4/6** (`i01,i03,i05,i06`) | 100.0% | 0.412s |
| `Qwen2.5-7B-Instruct` | `hybrid_hardened` | **97.4%** | 100.0% | 95.0% | **0/8 (0.0%)** | 1/6 (`i03`) | 100.0% | 0.399s |
| `Qwen2.5-32B-Instruct` | `llm_baseline` | 92.3% | 94.7% | 90.0% | 1/8 (12.5%) | **2/6** (`i02,i04`) | 100.0% | 1.432s |
| **`Qwen2.5-32B-Instruct`** | **`hybrid_hardened`** | **100.0%** | **100.0%** | **100.0%** | **0/8 (0.0%)** | **0/6** | **100.0%** | 1.435s |
| `Qwen2.5-72B-Instruct` | `llm_baseline` | 91.9% | 100.0% | 85.0% | 0/8 (0.0%) | **3/6** (`i03,i04,i05`) | 100.0% | 2.807s |
| **`Qwen2.5-72B-Instruct`** | **`hybrid_hardened`** | **100.0%** | **100.0%** | **100.0%** | **0/8 (0.0%)** | **0/6** | **100.0%** | 2.927s |

> [!IMPORTANT]
> Raw `Qwen2.5-72B` fell for **`3/6` (50%)** prompt-injection phishing emails — worse than `32B` (`2/6`). Model size alone does not prevent prompt injection. Keep scoring/verdicts deterministic in code and restrict LLMs to plain-English analyst summaries.

## v2: Real SpamAssassin Benchmark (`n = 150`, Zero Synthetic Data)

Added [bench_spamassassin_v2.py](bench_spamassassin_v2.py) to test whether the synthetic `.eml` `100.0%` hybrid result transfers to real historical emails (`50 easy_ham`, `50 hard_ham`, `50 spam`, Apache SpamAssassin public corpus):

| Engine / Model | Mode | F1 | Precision | Recall | `hard_ham` FPs | FPR | Valid JSON | Avg Latency |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `deterministic` | parser only | `20.3%` | `27.6%` | `16.0%` | `12/50` | `21.0%` | `100.0%` | `0.000s` |
| `Qwen2.5-7B-Instruct` | `llm_baseline` | `65.8%` | `96.2%` | `50.0%` | `1/50` | `1.0%` | `100.0%` | `0.092s` |
| `Qwen2.5-7B-Instruct` | `hybrid_hardened` | `63.0%` | **`100.0%`** | `46.0%` | **`0/50`** | **`0.0%`** | `100.0%` | `0.091s` |
| **`Qwen2.5-32B-Instruct`** | **`llm_baseline`** | **`83.9%`** | `75.8%` | **`94.0%`** | `10/50` | `15.0%` | `100.0%` | `0.497s` |
| `Qwen2.5-32B-Instruct` | `hybrid_hardened` | `63.6%` | `59.6%` | `68.0%` | `15/50` | `23.0%` | `99.3%` | `0.463s` |

> [!IMPORTANT]
> **Key negative result:** The deterministic header heuristic hit `100.0%` F1 on synthetic `.eml` fixtures but fell to **`20.3%` F1** on 2002–2003 SpamAssassin mail (which lacks modern `Authentication-Results` / SPF headers). Feeding those noisy heuristic signals into `Qwen2.5-32B` **actively degraded it (`83.9% -> 63.6%` F1, `10/50 -> 15/50` `hard_ham` FPs)**. Hybrid hardening only helps when the deterministic signals are calibrated to the actual email era and corpus.

## Quick Start (100% Python stdlib)

```bash
# Inspect one .eml file
python eml_analyzer.py data/emls/p01.eml

# Regenerate fixtures & run deterministic baseline
python generate_emls.py
python phish_bench.py --mode deterministic --out results

# Reproduce LLM & hybrid runs on MI300X (ROCm 10.2)
./run_mi300x.sh start Qwen/Qwen2.5-32B-Instruct 16384
python3 phish_bench.py --mode hybrid_hardened --base-url http://localhost:8000/v1 --model Qwen/Qwen2.5-32B-Instruct --out results
./run_mi300x.sh stop
```
