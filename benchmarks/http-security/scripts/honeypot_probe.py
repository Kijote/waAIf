"""Offline normalization coverage only; unlabeled traffic is not training data."""
import argparse
import itertools
import json
import secrets
import sys
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit
from stream_corpus import stream_hf
sys.path.insert(0,str(Path(__file__).resolve().parents[3]/"collector"))
from http_normalization import normalize

def probe(rows,limit):
    key=secrets.token_bytes(32)
    counts=Counter()
    for row in itertools.islice(rows,limit):
        counts["records"]+=1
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
                continue
            reason="invalid_target"
            parts=urlsplit(target)
            if parts.scheme or parts.netloc or not parts.path.startswith("/"):
                raise ValueError()
            reason="normalizer_rejected"
            evidence=normalize(key=key,method=method,query=parts.query.encode(),headers=list(headers.items()),body=b"")
            counts["normalized_metadata"]+=1
        except (ValueError,TypeError,KeyError,UnicodeError,RecursionError):
            counts["invalid_or_unsupported"]+=1
            counts["rejection:"+reason]+=1
    return dict(counts)

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--revision",required=True)
    p.add_argument("--limit",type=int,default=1000)
    a=p.parse_args()
    if not 1<=a.limit<=100000:
        p.error("invalid limit")
    rows=stream_hf("burpheart/Internet-background-noise",a.revision,"http_2024")
    iterator=iter(rows)
    try:
        result=probe(iterator,a.limit)
    finally:
        if hasattr(iterator,"close"):
            iterator.close()
    print(json.dumps(result,sort_keys=True),flush=True)

if __name__=="__main__":
    main()
