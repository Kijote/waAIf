"""Offline normalization coverage only; unlabeled traffic is not training data."""
import argparse
import itertools
import json
import secrets
import sys
import time
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit
from stream_corpus import stream_hf, stream_parquet
sys.path.insert(0,str(Path(__file__).resolve().parents[3]/"collector"))
from http_normalization import normalize
from evidence_fidelity import assess
from external_parameters import parameter_projection, digest_status

def probe(rows,limit,progress_every=0):
    started=time.monotonic()
    key=secrets.token_bytes(32)
    counts=Counter()
    for row in itertools.islice(rows,limit):
        counts["records"]+=1
        for field in ("BodyParam","UriParam"):
            state, projection = parameter_projection(row.get(field),key)
            counts[field+":"+state]+=1
            if projection is not None:
                counts[field+":nonempty_structure"]+=int(len(projection["nodes"])>1)
        for field, digest in (("Body","Body_hash"),("Data","Data_hash")):
            counts[field+":digest:"+digest_status(row.get(field),row.get(digest))]+=1
        try:
            reason="missing_fields"
            method=row["Method"]
            target=row["Path"]
            headers=row["Header"]
            body=row["Body"]
            reason="invalid_headers"
            if isinstance(headers,str):
                if len(headers)>16384:
                    raise ValueError()
                headers=json.loads(headers)
            if not isinstance(headers,dict) or not all(isinstance(k,str) and isinstance(v,str) for k,v in headers.items()):
                raise ValueError()
            reason="invalid_body_or_target"
            if not isinstance(body,str) or not isinstance(target,str) or len(target)>2048 or len(body)>16384:
                raise ValueError()
            # Escaped bodies cannot establish original wire fidelity.
            if body:
                counts["body_fidelity_unverified"]+=1
            reason="invalid_target"
            query=b""
            try:
                parts=urlsplit(target)
                if target=="*":
                    kind="asterisk"
                elif method=="CONNECT" and not target.startswith("/"):
                    kind="authority_candidate"
                elif parts.scheme in ("http","https") and parts.netloc:
                    kind="absolute"
                elif target.startswith("/") and not parts.netloc and not parts.fragment:
                    kind="origin"
                else:
                    kind="unclassified"
                if kind in ("origin","absolute"):
                    query=parts.query.encode()
            except ValueError:
                kind="unclassified"
            counts["target:"+kind]+=1
            reason="normalizer_rejected"
            evidence=normalize(key=key,method=method,query=query,headers=list(headers.items()),body=b"")
            counts["normalized_metadata"]+=1
            fidelity=assess(body,key=key,method=method,headers=list(headers.items()))
            counts["fidelity:"+fidelity["fidelity"]]+=1
            counts["fidelity_reason:"+fidelity["reason"]]+=1
        except (ValueError,TypeError,KeyError,UnicodeError,RecursionError):
            counts["invalid_or_unsupported"]+=1
            counts["rejection:"+reason]+=1
        if progress_every and counts["records"] % progress_every == 0:
            print(json.dumps({"partial": True, "elapsed_seconds": round(time.monotonic()-started, 2), "counts": dict(counts)}, sort_keys=True), flush=True, file=sys.stderr)
    return dict(counts)

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--revision")
    p.add_argument("--url")
    p.add_argument("--limit",type=int,default=1000)
    p.add_argument("--progress-every",type=int,default=0)
    a=p.parse_args()
    if a.progress_every < 0:
        p.error("invalid progress interval")
    if not 1<=a.limit<=100000:
        p.error("invalid limit")
    if bool(a.url)==bool(a.revision):
        p.error("provide exactly one source")
    rows=stream_parquet(a.url,limit=a.limit,honeypot=True) if a.url else stream_hf("burpheart/Internet-background-noise",a.revision,"http_2024")
    iterator=iter(rows)
    try:
        result=probe(iterator,a.limit,a.progress_every)
    finally:
        if hasattr(iterator,"close"):
            iterator.close()
    print(json.dumps(result,sort_keys=True),flush=True)

if __name__=="__main__":
    main()
