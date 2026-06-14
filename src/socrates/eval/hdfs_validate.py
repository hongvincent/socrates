"""Validate the sequence detector on the REAL DeepLog HDFS benchmark.

Data (not bundled; fetch separately):
    git clone --depth 1 https://github.com/wuyifan18/DeepLog  (data/hdfs_*)
Each line = a session as space-separated log-key ids. Train on normal only,
fix the threshold at ~1% FPR on training-normal violation rates, evaluate on
held-out normal (sampled) + all abnormal. Reports P/R/F1/AUC per (h,g).
"""
from __future__ import annotations
import sys, os, json, random
import numpy as np
sys.path.insert(0, "src")
from sklearn.metrics import precision_recall_fscore_support, roc_auc_score
from socrates.detect.deeplog import NGramPredictor, SequenceDetector

def load(path):
    out = []
    with open(path) as f:
        for line in f:
            toks = line.split()
            if toks: out.append(toks)
    return out

def main(data_dir="/tmp/DeepLog/data", n_normal_test=40000, seed=42):
    random.seed(seed)
    train = load(f"{data_dir}/hdfs_train")
    test_norm = load(f"{data_dir}/hdfs_test_normal")
    test_abn  = load(f"{data_dir}/hdfs_test_abnormal")
    random.shuffle(test_norm); test_norm = test_norm[:n_normal_test]
    vocab = sorted({t for s in train for t in s}, key=lambda x: int(x))
    seqs_te = test_norm + test_abn
    y = np.array([0]*len(test_norm) + [1]*len(test_abn))
    print(f"HDFS: train(normal)={len(train)} test_normal={len(test_norm)} test_abnormal={len(test_abn)} vocab={len(vocab)}")

    rows = []
    for h in (2, 3):
        for g in (3, 5, 9):
            det = SequenceDetector(NGramPredictor(h=h, g=g)).fit(train, vocab)
            s_tr = det.score(train)
            s_te = det.score(seqs_te)
            thr = np.quantile(s_tr, 0.99)
            pred = (s_te > thr).astype(int)
            p, r, f1, _ = precision_recall_fscore_support(y, pred, average="binary", zero_division=0)
            auc = roc_auc_score(y, s_te)
            fpr = float(pred[y==0].mean())
            rows.append(dict(h=h, g=g, precision=round(p,4), recall=round(r,4),
                             f1=round(f1,4), roc_auc=round(auc,4), fpr=round(fpr,4)))
            print(f"  h={h} g={g}  P={p:.3f} R={r:.3f} F1={f1:.3f} AUC={auc:.3f} FPR={fpr:.3f}")
    best = max(rows, key=lambda d: d["f1"])
    print(f"\nBEST: h={best['h']} g={best['g']}  F1={best['f1']} R={best['recall']} P={best['precision']} AUC={best['roc_auc']} FPR={best['fpr']}")
    os.makedirs("results", exist_ok=True)
    json.dump({"dataset":"HDFS (loghub/DeepLog)","protocol":"normal-only train, 1% FPR threshold",
               "n_train":len(train),"n_test_normal":len(test_norm),"n_test_abnormal":len(test_abn),
               "results":rows,"best":best}, open("results/hdfs_results.json","w"), indent=2)
    print("saved results/hdfs_results.json")

if __name__ == "__main__":
    main()
