# SOCRATES — Detection Results

Synthetic benchmark: **10,050 sessions / ~142k log lines**, 9,000 normal +
1,050 attacks across 7 scenarios (150 each). Unsupervised protocol: detectors
train on **normal traffic only**; thresholds fixed at ~1% FPR on training data;
evaluated on held-out normal + all attacks. Fully reproducible (`make all`, seed=42).

## Overall (test set: 2,700 normal + 1,050 attacks)

| Detector | Type | Precision | Recall | F1 | ROC-AUC | FPR |
|---|---|---:|---:|---:|---:|---:|
| CountZScore | count | 0.978 | 0.714 | 0.826 | 0.848 | 0.6% |
| PCA-residual | count | 0.965 | 0.576 | 0.722 | 0.793 | 0.8% |
| IsolationForest | count | 0.794 | 0.095 | 0.170 | 0.567 | 1.0% |
| DeepLog n-gram | sequence | 0.966 | 0.840 | 0.899 | 0.929 | 1.1% |
| DeepLog MLP | neural seq | 0.949 | 0.547 | 0.694 | 0.913 | 1.1% |
| **Ensemble (Count∣Seq)** | hybrid | **0.956** | **1.000** | **0.978** | — | 1.8% |

## Recall by attack type — the core finding

| Detector | SQLi | Exfil | Persist | PrivEsc | BruteForce | TokenB4Auth | AccessB4Token |
|---|---:|---:|---:|---:|---:|---:|---:|
| CountZScore | 1.00 | 1.00 | 1.00 | 1.00 | **1.00** | 0.00 | 0.00 |
| PCA-residual | 1.00 | 1.00 | 1.00 | 1.00 | 0.01 | 0.01 | 0.01 |
| DeepLog n-gram | 1.00 | 0.88 | 1.00 | 1.00 | 0.00 | **1.00** | **1.00** |
| **Ensemble** | **1.00** | **1.00** | **1.00** | **1.00** | **1.00** | **1.00** | **1.00** |

**Insight.** Count-based detectors see *signature* attacks (novel log templates)
and *frequency* spikes (brute force), but are structurally blind to *order*
attacks that reuse normal templates in an illegal sequence (token issued before
login; resources touched before a token exists). The sequence model is the
mirror image: it catches order attacks but misses pure-frequency ones. Neither
family alone is sufficient — the hybrid ensemble closes the gap, reaching
**100% recall at 1.8% FPR**.

A transparent n-gram outperformed the neural MLP here because the workflow is a
low-order Markov process; the neural model is retained as an ablation and would
pull ahead on logs with longer-range dependencies (the LSTM/Transformer path).

## Real-data validation — HDFS (loghub / DeepLog benchmark)

Beyond the synthetic benchmark, the sequence detector was run on the standard
**DeepLog HDFS** benchmark (real Hadoop logs: 4,855 normal training sessions,
40,000 normal + 16,838 abnormal test sessions). Data via
`git clone --depth 1 https://github.com/wuyifan18/DeepLog` (gitignored).
Reproduce: `python3 src/socrates/eval/hdfs_validate.py`.

| config | Precision | Recall | F1 | ROC-AUC | FPR |
|---|---:|---:|---:|---:|---:|
| n-gram h=3 g=9 | 0.957 | 0.609 | 0.744 | 0.802 | 1.2% |

The transparent n-gram baseline reaches **F1 0.74 / AUC 0.80 at ~1% FPR on real
logs**. Recall (0.61) trails the *published LSTM* DeepLog (~0.96): ~39% of
abnormal sessions keep every next-key within the model's top-9 candidates, which
an n-gram cannot separate but a learned recurrent model can. That gap is exactly
the LSTM/LogBERT step on the roadmap — and it is reported honestly rather than
hidden.

> The dataset is synthetic and intentionally designed to exercise both detector
> classes. Absolute numbers reflect that design; the transferable contribution is
> the methodology and the count-vs-sequence complementarity, not the headline F1.
