# SOCRATES — SOC Reasoning-Augmented Triage & Explanation System

> An LLM-powered SOC copilot that **detects** log anomalies with machine
> learning and **explains** them with MITRE ATT&CK-grounded reasoning, severity,
> enrichment, and a response playbook — turning a raw alert into an analyst-ready
> investigation. Runs fully offline (air-gapped) or on Amazon Bedrock / OpenAI.

Built as a focused demonstration of the intersection the role demands:
**ML-based threat & anomaly detection on security logs** (algorithm development)
fused with **LLM/agent engineering** for automated triage.

---

## Why this exists

A SOC drowns in alerts. Two failure modes dominate real anomaly detection on logs:

1. **Count-based detectors** (template frequency models) catch attacks that
   introduce *new* log signatures (SQLi payloads, exfil connections) but are
   **structurally blind to order-only attacks** that reuse normal log lines in an
   illegal sequence (a session token issued *before* login; resources touched
   *before* a token exists).
2. **Sequence models** catch those order attacks but miss pure-frequency abuse
   (brute force).

SOCRATES shows, with reproducible numbers, that **neither family alone is
enough** — and that a hybrid closes the gap — then layers an LLM copilot on top
to make each detection actionable.

## Architecture

```mermaid
flowchart LR
    A[Raw security logs] --> B[Drain parser<br/>templates + sessions]
    B --> C1[Count detectors<br/>CountZScore · PCA · IForest]
    B --> C2[Sequence model<br/>DeepLog n-gram / MLP]
    C1 --> D{Ensemble<br/>Count OR Sequence}
    C2 --> D
    D -->|anomalous| E[Evidence extractor<br/>indicators · order violations · IOCs]
    E --> F[RAG over MITRE ATT&CK<br/>TF-IDF retrieval]
    F --> G[LLM triage<br/>Bedrock / OpenAI / offline mock]
    E --> H[Agentic enrichment<br/>IP rep · asset · user risk]
    G --> I[[Analyst-ready alert<br/>verdict · severity · MITRE · playbook]]
    H --> I
```

## Key results

Synthetic benchmark — **10,050 sessions / ~142k log lines**, 7 attack scenarios.
Unsupervised protocol: detectors train on **normal traffic only**; thresholds
fixed at ~1% FPR; evaluated on held-out normal + all attacks. Reproducible: `make all` (seed 42).

| Detector | Type | Precision | Recall | F1 | ROC-AUC | FPR |
|---|---|---:|---:|---:|---:|---:|
| CountZScore | count | 0.978 | 0.714 | 0.826 | 0.848 | 0.6% |
| PCA-residual | count | 0.965 | 0.576 | 0.722 | 0.793 | 0.8% |
| IsolationForest | count | 0.794 | 0.095 | 0.170 | 0.567 | 1.0% |
| DeepLog n-gram | sequence | 0.966 | 0.840 | 0.899 | 0.929 | 1.1% |
| DeepLog MLP | neural seq | 0.949 | 0.547 | 0.694 | 0.913 | 1.1% |
| **Ensemble (Count∣Seq)** | hybrid | **0.956** | **1.000** | **0.978** | — | 1.8% |

**The point is the per-attack breakdown**, not the headline F1:

| | SQLi | Exfil | Persist | PrivEsc | BruteForce | Token-b4-Auth | Access-b4-Token |
|---|:--:|:--:|:--:|:--:|:--:|:--:|:--:|
| Count detector | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | ❌ |
| Sequence model | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ | ✅ |
| **Ensemble** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |

The triage layer maps every detected attack to its MITRE technique; on this
benchmark the offline reasoner reaches 100% technique mapping (evidence is
signature-separable). The same `eval_triage` harness scores a live LLM backend
when one is configured — see *Limitations*.

![per-scenario recall](results/recall_by_scenario.png)

## Quickstart

```bash
pip install -r requirements.txt
make all                 # generate -> parse -> train + evaluate (writes results/)
python3 src/socrates/copilot/pipeline.py     # produce triaged alerts (offline mock LLM)
python3 src/socrates/eval/eval_triage.py     # MITRE technique accuracy
uvicorn socrates.serve.app:app --app-dir src # REST API: POST /triage
```

Use a real LLM (optional):

```bash
export SOCRATES_LLM=bedrock   # or: openai  (needs OPENAI_API_KEY)
export SOCRATES_BEDROCK_MODEL=amazon.nova-lite-v1:0
```

## Repository layout

```
src/socrates/
  data/      generate.py (synthetic MITRE-tagged logs) · parse.py (Drain templating)
  detect/    features.py · baselines.py (CountZScore/PCA/IForest) · deeplog.py (n-gram/MLP)
  copilot/   knowledge.py (ATT&CK KB + RAG) · llm.py (Bedrock/OpenAI/mock) · tools.py · triage.py
  serve/     service.py (load-once inference) · app.py (FastAPI)
  eval/      run_experiments.py · eval_triage.py
results/     metrics.json · comparison.csv · plots · RESULTS.md · sample_alerts.md
tests/       test_pipeline.py (end-to-end + reproducibility assertions)
```

## Design decisions

- **From-scratch models (NumPy / scikit-learn), not a framework call.** The goal
  is to demonstrate the *algorithm*: a DeepLog-style next-event predictor with
  top-g tolerance, a PCA residual detector, and a transparent count z-score
  model. Production would port the sequence model to PyTorch/TF (LSTM/Transformer).
- **Unsupervised, normal-only training.** Mirrors reality: you rarely have
  labeled attacks; you model "normal" and flag deviations.
- **Pluggable, air-gapped-first LLM.** One interface, three backends; the offline
  deterministic reasoner keeps the whole pipeline runnable in CI / on-prem —
  matching how a security vendor ships AI into isolated customer environments.
- **RAG over ATT&CK** so technique guidance is retrieved, not hard-coded.

## Limitations & roadmap

- The dataset is **synthetic**, intentionally built to exercise count- vs
  sequence-detectable attacks; absolute scores reflect that design. Next: validate
  on public corpora (HDFS / BGL from `loghub`, CICIDS2017).
- The offline triage reasoner is rule+KB-grounded; the LLM-as-judge evaluation of
  a live model (faithfulness, hallucinated-IOC rate) is wired but unscored here.
- Roadmap: PyTorch LSTM/LogBERT sequence model · streaming/online detection ·
  concept-drift handling · feedback loop from analyst dispositions.

## License

MIT © 2026 Hong Subin ([github.com/hongvincent](https://github.com/hongvincent))
