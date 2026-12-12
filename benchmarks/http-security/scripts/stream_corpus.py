"""Read pinned remote datasets without retaining raw records."""
import argparse
import itertools
import json
import re
from collections import Counter

def inspect(rows, limit):
    if not 1 <= limit <= 100000:
        raise ValueError("invalid record limit")
    counts=Counter()
    total=0
    for row in itertools.islice(rows,limit):
        total+=1
        if not isinstance(row,dict):
            counts["non_mapping"]+=1
            continue
        counts["mapping"]+=1
        for value in row.values():
            counts["value_type:"+type(value).__name__]+=1
    return {"records":total,"counts":dict(counts)}

def stream_hf(repo, revision, split, config=None):
    if not re.fullmatch(r"[0-9a-f]{40}",revision):
        raise ValueError("immutable Hugging Face revision required")
    from datasets import load_dataset
    return load_dataset(repo,name=config,revision=revision,split=split,streaming=True,trust_remote_code=False)

def stream_parquet(url,limit=100000,honeypot=False):
    if not 1<=limit<=100000:
        raise ValueError("invalid record limit")
    from urllib.parse import urlsplit
    parsed=urlsplit(url)
    if parsed.scheme!="https" or parsed.hostname!="huggingface.co" or parsed.username or parsed.password or parsed.query or parsed.fragment or not re.search(r"/resolve/[0-9a-f]{40}/",parsed.path) or not parsed.path.endswith(".parquet"):
        raise ValueError("pinned Hugging Face HTTPS parquet URL required")
    import duckdb
    with duckdb.connect(":memory:") as db:
        db.execute("SET memory_limit='2GB'")
        db.execute("SET threads=1")
        db.execute("LOAD httpfs")
        db.execute("SET auto_fallback_to_full_download=false")
        columns = '"Method", "Path", "Header", "Body", "BodyParam", "UriParam", "Data", "Body_hash", "Data_hash"' if honeypot else "*"
        cursor=db.execute("SELECT "+columns+" FROM read_parquet(?) LIMIT ?",[url,limit])
        names=[d[0] for d in cursor.description]
        while True:
            batch=cursor.fetchmany(64)
            if not batch:
                break
            for row in batch:
                yield dict(zip(names,row))

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--source",choices=["huggingface","parquet"],required=True)
    p.add_argument("--repo")
    p.add_argument("--revision")
    p.add_argument("--split",default="train")
    p.add_argument("--config")
    p.add_argument("--url")
    p.add_argument("--limit",type=int,default=1000)
    a=p.parse_args()
    if not 1<=a.limit<=100000:
        p.error("limit must be 1..100000")
    if a.source=="huggingface":
        if not a.repo or not a.revision:
            p.error("repo and revision required")
        rows=stream_hf(a.repo,a.revision,a.split,a.config)
    else:
        if not a.url:
            p.error("url required")
        rows=stream_parquet(a.url)
    try:
        print(json.dumps(inspect(rows,a.limit),sort_keys=True))
    finally:
        if hasattr(rows,"close"):
            rows.close()

if __name__=="__main__":
    main()
