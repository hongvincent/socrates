"""Feature extraction + train/test split for log anomaly detection.

Unsupervised protocol (DeepLog-style): the model only ever *trains* on normal
sessions. The test set holds out normal sessions PLUS all anomalies, so we
measure how well a normal-only model flags unseen attacks.
"""
from __future__ import annotations
import json
import numpy as np

def load_sequences(path="data/parsed/sequences.json"):
    with open(path) as f:
        data = json.load(f)
    sids = list(data.keys())
    seqs = [data[s]["seq"] for s in sids]
    y = np.array([data[s]["label"] for s in sids], dtype=int)
    scen = [data[s]["scenario"] for s in sids]
    vocab = sorted({e for s in seqs for e in s}, key=lambda x: int(x[1:]))
    return sids, seqs, y, scen, vocab

def count_matrix(seqs, vocab):
    idx = {e: i for i, e in enumerate(vocab)}
    X = np.zeros((len(seqs), len(vocab)), dtype=float)
    for r, s in enumerate(seqs):
        for e in s:
            X[r, idx[e]] += 1.0
    return X

def split_normal_only(y, seed=42, test_normal_frac=0.3):
    """Train = normal subset; Test = held-out normal + all anomalies."""
    rng = np.random.default_rng(seed)
    normal_idx = np.where(y == 0)[0]
    anom_idx = np.where(y == 1)[0]
    rng.shuffle(normal_idx)
    n_test_norm = int(len(normal_idx) * test_normal_frac)
    test_norm = normal_idx[:n_test_norm]
    train_norm = normal_idx[n_test_norm:]
    test_idx = np.concatenate([test_norm, anom_idx])
    rng.shuffle(test_idx)
    return train_norm, test_idx
