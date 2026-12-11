"""Offline structural baseline; only explicitly approved samples train it."""
from collections import Counter
from evidence_pipeline import structural_signature

class BehavioralBaseline:
    def __init__(self, min_samples=20, min_frequency=0.05):
        if not 1 <= min_samples <= 10000 or not 0 < min_frequency <= 1:
            raise ValueError("invalid baseline configuration")
        self.min_samples = min_samples
        self.min_frequency = min_frequency
        self._profiles = {}
        self._frozen = False

    def train(self, endpoint, method, evidence, *, approved=False):
        if self._frozen or approved is not True:
            raise ValueError("training not authorized")
        if not isinstance(endpoint, str) or not 0 < len(endpoint) <= 256:
            raise ValueError("invalid endpoint")
        if method not in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
            raise ValueError("invalid method")
        signature = structural_signature(evidence)
        profile = (endpoint, method)
        if profile not in self._profiles and len(self._profiles) >= 100:
            raise ValueError("profile capacity reached")
        counts = self._profiles.setdefault(profile, Counter())
        if sum(counts.values()) >= 10000:
            raise ValueError("sample capacity reached")
        if signature not in counts and len(counts) >= 256:
            raise ValueError("shape capacity reached")
        counts[signature] += 1

    def freeze(self):
        self._frozen = True

    def evaluate(self, endpoint, method, evidence):
        if not self._frozen:
            raise ValueError("baseline must be frozen")
        counts = self._profiles.get((endpoint, method), {})
        total = sum(counts.values())
        if total < self.min_samples:
            return {"state": "insufficient_baseline", "score": None, "samples": total}
        frequency = counts.get(structural_signature(evidence), 0) / total
        return {"state": "anomalous" if frequency < self.min_frequency else "typical",
                "score": 1 - frequency, "samples": total}
