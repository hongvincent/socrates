"""DeepLog-style sequence anomaly detection via next-event prediction.

Idea (Du et al., CCS'17): learn the distribution of the next log key given a
window of recent keys, training on NORMAL sequences only. At inference, a
position is a *violation* if the observed next key is not among the model's
top-g predicted candidates. A session's anomaly score is its violation rate.

Two interchangeable predictors:
  * NGramPredictor   -- classical, transparent Markov back-off model.
  * MLPPredictor     -- a small neural net (one-hot window -> softmax key).
Both expose .top_g(window) so the detector logic is shared.
"""
from __future__ import annotations
import numpy as np
from collections import defaultdict, Counter

class _Vocab:
    def __init__(self, vocab):
        self.itos = list(vocab); self.stoi = {e: i for i, e in enumerate(self.itos)}
        self.V = len(self.itos)

class NGramPredictor:
    def __init__(self, h=5, g=3):
        self.h, self.g = h, g
    def fit(self, seqs, vocab):
        self.vocab = _Vocab(vocab)
        self.table = defaultdict(Counter)
        self.uni = Counter()
        for s in seqs:
            idx = [self.vocab.stoi[e] for e in s]
            for i in range(len(idx)):
                self.uni[idx[i]] += 1
                if i >= self.h:
                    self.table[tuple(idx[i-self.h:i])][idx[i]] += 1
        self.global_top = [k for k,_ in self.uni.most_common(self.g)]
        return self
    def top_g(self, window):
        c = self.table.get(tuple(window))
        if not c:
            return None   # unseen context -> caller treats as violation
        return [k for k,_ in c.most_common(self.g)]

class MLPPredictor:
    def __init__(self, h=5, g=3, hidden=(64,), seed=42, max_iter=40):
        from sklearn.neural_network import MLPClassifier
        self.h, self.g = h, g
        self.clf = MLPClassifier(hidden_layer_sizes=hidden, random_state=seed,
                                 max_iter=max_iter, early_stopping=False)
    def _feat(self, window):
        x = np.zeros(self.h * self.V, dtype=np.float32)
        for j, e in enumerate(window):
            x[j*self.V + e] = 1.0
        return x
    def fit(self, seqs, vocab):
        self.vocab = _Vocab(vocab); self.V = self.vocab.V
        Xs, ys = [], []
        for s in seqs:
            idx = [self.vocab.stoi[e] for e in s]
            for i in range(self.h, len(idx)):
                Xs.append(self._feat(idx[i-self.h:i])); ys.append(idx[i])
        self.clf.fit(np.array(Xs), np.array(ys))
        self.classes_ = list(self.clf.classes_)
        return self
    def top_g(self, window):
        proba = self.clf.predict_proba(self._feat(window).reshape(1, -1))[0]
        top = np.argsort(proba)[::-1][:self.g]
        return [self.classes_[i] for i in top]

class SequenceDetector:
    """Wraps a predictor; session score = fraction of violating positions."""
    def __init__(self, predictor):
        self.p = predictor
    def fit(self, seqs, vocab):
        self.p.fit(seqs, vocab); self.stoi = self.p.vocab.stoi; self.h = self.p.h
        return self
    def _score_one(self, s):
        idx = [self.stoi.get(e) for e in s]
        if any(v is None for v in idx):     # token never seen in normal training
            return 1.0
        if len(idx) <= self.h:
            return 0.0
        viol = 0; tot = 0
        for i in range(self.h, len(idx)):
            tot += 1
            tg = self.p.top_g(idx[i-self.h:i])
            if tg is None or idx[i] not in tg:
                viol += 1
        return viol / max(tot, 1)
    def score(self, seqs):
        return np.array([self._score_one(s) for s in seqs])
