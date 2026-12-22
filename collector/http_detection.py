"""Offline detector adapter; caller supplies trusted application route template."""
from http_normalization import normalize
from http_features import features
from http_context import context_features
from field_baseline import FieldBaseline

class HTTPDetector:
    def __init__(self, key):
        if len(key)<32:
            raise ValueError("invalid key")
        self.key = key
        self.model = FieldBaseline()

    def evidence(self, method, path, query, headers, body):
        envelope = normalize(key=self.key, method=method, query=query, headers=headers, body=body)
        projection = features(envelope)
        if projection["body_state"] not in ("parsed","absent"):
            return None
        nodes = projection["nodes"] + context_features(path,headers,self.key)
        if len(nodes)>1024:
            raise ValueError("feature capacity")
        nodes.append({"path":["body_state",projection["body_state"]],"type":"present"})
        return {"policy":"structural","projection":{"nodes":nodes}}

    def train(self, route, method, path, query, headers, body, *, approved=False):
        evidence = self.evidence(method,path,query,headers,body)
        if evidence is None:
            raise ValueError("unsupported training evidence")
        self.model.train(route,method,evidence,approved=approved)

    def freeze(self):
        self.model.freeze()

    def evaluate(self, route, method, path, query, headers, body):
        try:
            evidence = self.evidence(method,path,query,headers,body)
        except (ValueError,UnicodeError,RecursionError):
            return {"state":"invalid_evidence","reasons":[]}
        if evidence is None:
            return {"state":"unsupported_or_invalid_body","reasons":[]}
        return self.model.evaluate(route,method,evidence)
