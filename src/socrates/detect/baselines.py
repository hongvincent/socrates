"""Count-vector anomaly detectors: PCA residual (Xu et al.) and Isolation Forest."""
from __future__ import annotations
import numpy as np
from sklearn.decomposition import PCA
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import IsolationForest

class PCAResidualDetector:
    """Anomaly = large reconstruction residual in the normal subspace."""
    def __init__(self, n_components=0.95):
        self.scaler = StandardScaler()
        self.n_components = n_components
    def fit(self, X):
        Xs = self.scaler.fit_transform(X)
        self.pca = PCA(n_components=self.n_components, svd_solver="full").fit(Xs)
        recon = self.pca.inverse_transform(self.pca.transform(Xs))
        self.train_resid = np.sqrt(((Xs - recon) ** 2).sum(1))
        return self
    def score(self, X):
        Xs = self.scaler.transform(X)
        recon = self.pca.inverse_transform(self.pca.transform(Xs))
        return np.sqrt(((Xs - recon) ** 2).sum(1))   # higher = more anomalous
    def threshold(self, q=0.99):
        return np.quantile(self.train_resid, q)

class IForestDetector:
    def __init__(self, seed=42):
        self.scaler = StandardScaler()
        self.model = IsolationForest(n_estimators=200, contamination="auto", random_state=seed)
    def fit(self, X):
        self.model.fit(self.scaler.fit_transform(X)); return self
    def score(self, X):
        return -self.model.score_samples(self.scaler.transform(X))  # higher = more anomalous

class CountZScoreDetector:
    """Transparent count detector: anomaly = max per-template z-score vs normal.

    Catches BOTH novel templates (std~0 -> huge z) and frequency spikes
    (e.g., brute-force login failures). Blind to pure-order attacks (counts
    unchanged) -- by design, that's where the sequence model takes over.
    """
    def fit(self, X):
        self.mu = X.mean(0)
        self.sd = X.std(0); self.sd[self.sd < 1e-9] = 1e-9
        return self
    def score(self, X):
        z = (X - self.mu) / self.sd
        return z.max(axis=1)   # largest positive deviation in any template
