"""Offline field-level model over pseudonymized structural evidence."""
from collections import Counter
from evidence_pipeline import structural_signature

class FieldBaseline:
    def __init__(self):
        self.profiles = {}
        self.frozen = False

    def train(self, endpoint, method, evidence, *, approved=False):
        if self.frozen or approved is not True:
            raise ValueError("training not authorized")
        structural_signature(evidence)
        if not isinstance(endpoint, str) or not 0 < len(endpoint) <= 256:
            raise ValueError("invalid endpoint")
        if method not in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
            raise ValueError("invalid method")
        k = (endpoint, method)
        if k not in self.profiles and len(self.profiles) >= 100:
            raise ValueError("profile capacity")
        total, fields = self.profiles.get(k, (0, {}))
        nodes = {tuple(n["path"]): n["type"] for n in evidence["projection"]["nodes"]}
        if total >= 10000 or len(set(fields) | set(nodes)) > 2048:
            raise ValueError("profile capacity")
        for path, kind in nodes.items():
            fields.setdefault(path, Counter())[kind] += 1
        self.profiles[k] = (total + 1, fields)

    def freeze(self):
        self.frozen = True

    def evaluate(self, endpoint, method, evidence):
        if not self.frozen:
            raise ValueError("baseline must be frozen")
        structural_signature(evidence)
        total, fields = self.profiles.get((endpoint, method), (0, {}))
        if total < 20:
            return {"state": "insufficient_baseline", "reasons": []}
        nodes = {tuple(n["path"]): n["type"] for n in evidence["projection"]["nodes"]}
        reasons = []
        for path, kinds in fields.items():
            if path not in nodes and sum(kinds.values()) == total:
                reasons.append("missing_frequent_field")
            elif path in nodes and nodes[path] not in kinds:
                reasons.append("unseen_field_type")
        for path in nodes.keys() - fields.keys():
            reasons.append("unseen_field")
        return {"state": "anomalous" if reasons else "typical", "reasons": reasons}
