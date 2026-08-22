"""Encoding, MNEMOSYNE retrieval (FAISS), and the supervised baseline.

Deliberately unsophisticated. Week one buys nothing from a bigger model and pays
for it in interpretability -- if simple featurisation plus k-NN cannot show
signal, a transformer is much more likely to be overfitting than insight.

Two components:

* `FlowEncoder` -- fits on training rows only (standardisation statistics and
  categorical vocabularies both). Fitting the encoder on the full frame is a
  quiet, common leak: it lets test-set distribution information into the
  training representation.

* `RetrievalScorer` -- MNEMOSYNE. A FAISS index over known-malicious training
  vectors; a test flow scores by similarity to its nearest known-bad neighbours.
  Falls back to scikit-learn's NearestNeighbors when FAISS is unavailable, so
  the harness runs on a laptop before the environment is finished.

* `SupervisedBaseline` -- XGBoost, falling back to HistGradientBoosting. This is
  not decoration. If a gradient-boosted tree on the same features beats the
  retrieval, the value is in the featurisation rather than the retrieval, and
  MNEMOSYNE's architecture story needs revisiting. That is a real finding and
  the harness should be able to surface it.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

import numpy as np
import pandas as pd

from .features import FeatureSet

log = logging.getLogger(__name__)

try:
    import faiss  # type: ignore
    _HAVE_FAISS = True
except ImportError:  # pragma: no cover
    _HAVE_FAISS = False

try:
    from sklearn.neighbors import NearestNeighbors
    _HAVE_SKLEARN = True
except ImportError:  # pragma: no cover
    _HAVE_SKLEARN = False

try:
    import xgboost as xgb  # type: ignore
    _HAVE_XGB = True
except ImportError:  # pragma: no cover
    _HAVE_XGB = False


# ---------------------------------------------------------------------------
# Encoding
# ---------------------------------------------------------------------------

@dataclass
class EncoderStats:
    numeric_mean: np.ndarray
    numeric_scale: np.ndarray
    vocabularies: dict[str, dict[str, int]]
    max_cardinality: int


class FlowEncoder:
    """Numeric standardisation + hashed one-hot for categoricals.

    High-cardinality categoricals (JA4 strings, IPs) are hashed into a fixed
    number of buckets rather than one-hot expanded, which keeps the vector width
    bounded and, usefully, means an unseen test-set value lands in *some* bucket
    instead of being silently dropped.
    """

    def __init__(self, feature_set: FeatureSet, *, n_buckets: int = 64, seed: int = 20260808):
        self.feature_set = feature_set
        self.n_buckets = n_buckets
        self.seed = seed
        self.stats: EncoderStats | None = None

    # -- fitting --------------------------------------------------------
    def fit(self, frame: pd.DataFrame) -> "FlowEncoder":
        numeric = self._numeric_matrix(frame)
        mean = np.nanmean(numeric, axis=0)
        mean = np.where(np.isfinite(mean), mean, 0.0)
        centred = numeric - mean
        scale = np.nanstd(centred, axis=0)
        scale = np.where(np.isfinite(scale) & (scale > 1e-9), scale, 1.0)

        vocabularies: dict[str, dict[str, int]] = {}
        for col in self.feature_set.categorical:
            if col not in frame.columns:
                continue
            values = frame[col].dropna().astype(str).unique()
            vocabularies[col] = {v: i for i, v in enumerate(sorted(values))}

        self.stats = EncoderStats(mean, scale, vocabularies, self.n_buckets)
        return self

    # -- transform ------------------------------------------------------
    def transform(self, frame: pd.DataFrame) -> np.ndarray:
        if self.stats is None:
            raise RuntimeError("FlowEncoder.fit must be called before transform")

        numeric = self._numeric_matrix(frame)
        numeric = (numeric - self.stats.numeric_mean) / self.stats.numeric_scale
        numeric = np.nan_to_num(numeric, nan=0.0, posinf=0.0, neginf=0.0)
        # Clip extreme outliers: a single 10^9-byte flow otherwise dominates
        # every Euclidean distance in the index.
        numeric = np.clip(numeric, -10.0, 10.0)

        blocks = [numeric]
        for col in self.feature_set.categorical:
            blocks.append(self._hash_block(frame, col))
        if len(blocks) == 1:
            return blocks[0].astype(np.float32)
        return np.hstack(blocks).astype(np.float32)

    def fit_transform(self, frame: pd.DataFrame) -> np.ndarray:
        return self.fit(frame).transform(frame)

    # -- internals ------------------------------------------------------
    def _numeric_matrix(self, frame: pd.DataFrame) -> np.ndarray:
        cols = [c for c in self.feature_set.numeric if c in frame.columns]
        if not cols:
            return np.zeros((len(frame), 0), dtype=float)
        return frame[cols].apply(pd.to_numeric, errors="coerce").to_numpy(dtype=float)

    def _hash_block(self, frame: pd.DataFrame, col: str) -> np.ndarray:
        block = np.zeros((len(frame), self.n_buckets), dtype=float)
        if col not in frame.columns:
            return block
        values = frame[col].astype("string").fillna("__missing__").astype(str)
        # Deterministic hash: Python's is salted per process, which would make
        # runs unreproducible -- and reproducibility is the point of the seed.
        seeds = np.array(
            [
                int.from_bytes(
                    __import__("hashlib").blake2b(
                        f"{col}={v}".encode(), digest_size=8,
                        key=self.seed.to_bytes(8, "little"),
                    ).digest(),
                    "little",
                )
                % self.n_buckets
                for v in values
            ]
        )
        block[np.arange(len(frame)), seeds] = 1.0
        return block


# ---------------------------------------------------------------------------
# MNEMOSYNE: retrieval scorer
# ---------------------------------------------------------------------------

class _BruteForceIndex:
    """Exact L2 k-NN in numpy, chunked to keep memory bounded.

    Only used when neither FAISS nor scikit-learn is installed. Results are
    identical to FAISS IndexFlatL2 -- both are exact -- so this is a speed
    fallback, not an accuracy compromise.
    """

    def __init__(self, vectors: np.ndarray, chunk: int = 2048):
        self.vectors = np.ascontiguousarray(vectors.astype(np.float32))
        self.sq_norms = (self.vectors ** 2).sum(axis=1)
        self.chunk = chunk

    def search(self, queries: np.ndarray, k: int) -> np.ndarray:
        k = min(k, len(self.vectors))
        out = np.empty((len(queries), k), dtype=np.float32)
        for start in range(0, len(queries), self.chunk):
            block = queries[start:start + self.chunk]
            # |a-b|^2 = |a|^2 - 2ab + |b|^2
            d2 = (
                (block ** 2).sum(axis=1)[:, None]
                - 2.0 * block @ self.vectors.T
                + self.sq_norms[None, :]
            )
            np.maximum(d2, 0.0, out=d2)
            idx = np.argpartition(d2, kth=k - 1, axis=1)[:, :k]
            out[start:start + len(block)] = np.sqrt(
                np.take_along_axis(d2, idx, axis=1)
            )
        return out



class RetrievalScorer:
    """k-NN similarity to known-malicious training flows.

    Score is the negative mean distance to the k nearest known-bad vectors, so
    higher means more suspicious. Optionally subtracts distance to the nearest
    known-*good* vectors (`contrast=True`), which is a meaningful improvement:
    without it, any flow in a dense region of space scores high regardless of
    whether that region is malicious.
    """

    def __init__(self, k: int = 10, *, contrast: bool = True, seed: int = 20260808):
        self.k = k
        self.contrast = contrast
        self.seed = seed
        self._bad_index = None
        self._good_index = None
        self._backend = (
            "faiss" if _HAVE_FAISS
            else "sklearn" if _HAVE_SKLEARN
            else "numpy-bruteforce"
        )

    def _build(self, vectors: np.ndarray):
        vectors = np.ascontiguousarray(vectors.astype(np.float32))
        if _HAVE_FAISS:
            index = faiss.IndexFlatL2(vectors.shape[1])
            index.add(vectors)
            return index
        if _HAVE_SKLEARN:
            nn = NearestNeighbors(n_neighbors=min(self.k, len(vectors)), algorithm="auto")
            nn.fit(vectors)
            return nn
        # Pure-numpy brute force. Slower, but it means the harness runs on a
        # bare interpreter before the environment is finished -- and it gives
        # identical answers, so a result computed here is not second-class.
        return _BruteForceIndex(vectors)

    def _search(self, index, vectors: np.ndarray, k: int) -> np.ndarray:
        vectors = np.ascontiguousarray(vectors.astype(np.float32))
        if _HAVE_FAISS and isinstance(index, faiss.Index):
            distances, _ = index.search(vectors, k)
            return np.sqrt(np.maximum(distances, 0.0))  # FAISS returns squared L2
        if isinstance(index, _BruteForceIndex):
            return index.search(vectors, k)
        distances, _ = index.kneighbors(vectors, n_neighbors=k)
        return distances

    def fit(self, vectors: np.ndarray, labels: np.ndarray) -> "RetrievalScorer":
        labels = np.asarray(labels)
        bad = vectors[labels == 1]
        if len(bad) == 0:
            raise ValueError("No malicious training vectors to index")
        self._bad_index = self._build(bad)
        self._n_bad = len(bad)

        if self.contrast:
            good = vectors[labels == 0]
            if len(good):
                self._good_index = self._build(good)
                self._n_good = len(good)
            else:
                log.warning("No benign training vectors; disabling contrast")
                self.contrast = False
        return self

    def score(self, vectors: np.ndarray) -> np.ndarray:
        if self._bad_index is None:
            raise RuntimeError("RetrievalScorer.fit must be called before score")
        k_bad = min(self.k, self._n_bad)
        bad_dist = self._search(self._bad_index, vectors, k_bad).mean(axis=1)
        score = -bad_dist
        if self.contrast and self._good_index is not None:
            k_good = min(self.k, self._n_good)
            good_dist = self._search(self._good_index, vectors, k_good).mean(axis=1)
            score = good_dist - bad_dist
        return score.astype(float)

    @property
    def backend(self) -> str:
        return self._backend


# ---------------------------------------------------------------------------
# Supervised baseline
# ---------------------------------------------------------------------------

class _LogisticFallback:
    """Class-weighted logistic regression in numpy (L-BFGS-free, plain GD).

    Last-resort supervised baseline when neither xgboost nor scikit-learn is
    present. Weaker than a boosted tree, and the report says so -- but it keeps
    the comparison arm alive rather than silently dropping it, which would make
    the ablation look better-supported than it is.
    """

    def __init__(self, *, seed: int = 20260808, n_iter: int = 400, lr: float = 0.5):
        self.seed = seed
        self.n_iter = n_iter
        self.lr = lr
        self.weights: np.ndarray | None = None

    def fit(self, x: np.ndarray, y: np.ndarray) -> "_LogisticFallback":
        x = np.hstack([x, np.ones((len(x), 1), dtype=np.float32)])
        y = np.asarray(y, dtype=np.float64)
        n_pos = max(float((y == 1).sum()), 1.0)
        n_neg = max(float((y == 0).sum()), 1.0)
        weight = np.where(y == 1, n_neg / n_pos, 1.0)
        weight /= weight.mean()

        w = np.zeros(x.shape[1], dtype=np.float64)
        for _ in range(self.n_iter):
            z = np.clip(x @ w, -30, 30)
            p = 1.0 / (1.0 + np.exp(-z))
            grad = x.T @ (weight * (p - y)) / len(y)
            w -= self.lr * grad
        self.weights = w
        return self

    def predict_proba(self, x: np.ndarray) -> np.ndarray:
        x = np.hstack([x, np.ones((len(x), 1), dtype=np.float32)])
        z = np.clip(x @ self.weights, -30, 30)
        p = 1.0 / (1.0 + np.exp(-z))
        return np.column_stack([1.0 - p, p])


class SupervisedBaseline:
    """XGBoost, or HistGradientBoosting, or a numpy logistic fallback."""

    def __init__(self, *, seed: int = 20260808, n_estimators: int = 300, max_depth: int = 6):
        self.seed = seed
        self.n_estimators = n_estimators
        self.max_depth = max_depth
        self._model = None
        self._backend = (
            "xgboost" if _HAVE_XGB
            else "sklearn-histgb" if _HAVE_SKLEARN
            else "numpy-logistic (WEAK -- install xgboost)"
        )

    def fit(self, vectors: np.ndarray, labels: np.ndarray) -> "SupervisedBaseline":
        labels = np.asarray(labels)
        n_pos = max(int((labels == 1).sum()), 1)
        n_neg = max(int((labels == 0).sum()), 1)

        if _HAVE_XGB:
            self._model = xgb.XGBClassifier(
                n_estimators=self.n_estimators,
                max_depth=self.max_depth,
                learning_rate=0.1,
                subsample=0.8,
                colsample_bytree=0.8,
                random_state=self.seed,
                n_jobs=-1,
                eval_metric="aucpr",
                scale_pos_weight=n_neg / n_pos,
                tree_method="hist",
            )
        elif _HAVE_SKLEARN:
            from sklearn.ensemble import HistGradientBoostingClassifier

            self._model = HistGradientBoostingClassifier(
                max_iter=self.n_estimators,
                max_depth=self.max_depth,
                learning_rate=0.1,
                random_state=self.seed,
            )
        else:
            self._model = _LogisticFallback(seed=self.seed)
        self._model.fit(vectors, labels)
        return self

    def score(self, vectors: np.ndarray) -> np.ndarray:
        if self._model is None:
            raise RuntimeError("SupervisedBaseline.fit must be called before score")
        return self._model.predict_proba(vectors)[:, 1].astype(float)

    @property
    def backend(self) -> str:
        return self._backend


def environment_report() -> str:
    if _HAVE_FAISS:
        knn = "faiss"
    elif _HAVE_SKLEARN:
        knn = "sklearn NearestNeighbors"
    else:
        knn = "numpy brute force (SLOW -- pip install faiss-cpu)"

    if _HAVE_XGB:
        supervised = "xgboost"
    elif _HAVE_SKLEARN:
        supervised = "sklearn HistGB"
    else:
        supervised = "numpy logistic (WEAK -- pip install xgboost)"

    return f"knn={knn}, supervised={supervised}"
