"""Trained-model bundle: everything needed to classify a live flow.

A bundle pins the feature order and label set alongside the estimator, so the
live system can never feed columns in the wrong order or misread a class index.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Tuple

import joblib
import numpy as np

from .features import FEATURE_NAMES


@dataclass
class ModelBundle:
    estimator: object            # fitted sklearn-style classifier
    classes: List[str]           # class label strings, index-aligned to estimator
    feature_names: List[str]     # expected feature order
    n: object                    # the N this model was trained for (int or "full")
    model_type: str              # "rf" or "xgb"

    def predict(self, vector: List[float]) -> Tuple[str, float]:
        """Classify one feature vector -> (label, confidence in [0,1])."""
        x = np.asarray(vector, dtype=float).reshape(1, -1)
        proba = self.estimator.predict_proba(x)[0]
        idx = int(np.argmax(proba))
        return self.classes[idx], float(proba[idx])

    def save(self, path: str) -> None:
        joblib.dump(
            {
                "estimator": self.estimator,
                "classes": list(self.classes),
                "feature_names": list(self.feature_names),
                "n": self.n,
                "model_type": self.model_type,
            },
            path,
        )

    @classmethod
    def load(cls, path: str) -> "ModelBundle":
        d = joblib.load(path)
        b = cls(
            estimator=d["estimator"],
            classes=d["classes"],
            feature_names=d["feature_names"],
            n=d["n"],
            model_type=d["model_type"],
        )
        if b.feature_names != FEATURE_NAMES:
            raise ValueError(
                "Model was trained on a different feature set than the current "
                "features.py. Retrain, or you will silently mis-score live flows."
            )
        return b
