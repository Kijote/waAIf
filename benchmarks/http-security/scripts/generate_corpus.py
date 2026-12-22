"""Synthetic contract corpus, not a security attack dataset."""
import argparse
import hashlib
import json
import random
from pathlib import Path
from xml.sax.saxutils import escape

FAMILIES={"catalog":"item","orders":"quantity","accounts":"level","search":"page","uploads":"size"}
FORMATS=("json","form","xml","multipart")
SEED=20261211

def encode(fmt, field, value, optional):
    fields={field:value}
    if optional:
        fields["note"]="synthetic"
    if fmt=="json":
        return "application/json",json.dumps(fields,separators=(",",":"))
    if fmt=="form":
        from urllib.parse import urlencode
        return "application/x-www-form-urlencoded",urlencode(fields)
    if fmt=="xml":
        return "application/xml","<request>"+"".join("<"+k+">"+escape(str(v))+"</"+k+">" for k,v in fields.items())+"</request>"
    return "multipart/form-data; boundary=fixture","".join("--fixture\r\nContent-Disposition: form-data; name=\""+k+"\"\r\n\r\n"+str(v)+"\r\n" for k,v in fields.items())+"--fixture--\r\n"

def generate():
    rng=random.Random(SEED)
    for family,field in FAMILIES.items():
        for fmt in FORMATS:
            for group in range(50):
                split="train" if group<30 else "validation" if group<40 else "test"
                group_id=f"{family}:{fmt}:{group}"
                for i in range(11):
                    violation=i==10
                    value=rng.randrange(0,100000)
                    name=field
                    if violation:
                        if group%2:
                            value=-value-1
                        else:
                            name="unexpected"
                    media,body=encode(fmt,name,value,group%5==0)
                    uid=hashlib.sha256(f"v1:{group_id}:{i}".encode()).hexdigest()
                    yield {"id":uid,"source":"synthetic-generator-v1","seed":SEED,
                           "application_family":family,"route":"/api/"+family,"method":"POST",
                           "format":fmt,"content_type":media,"body":body,"group":group_id,
                           "split":split,"label":"contract_violation" if violation else "benign",
                           "rationale":("negative value" if group%2 else "missing required field") if violation else "valid nonnegative value",
                           "evidence":"synthetic body","license":"project-generated; no external dataset"}

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--output",required=True,type=Path)
    args=parser.parse_args()
    with args.output.open("x",encoding="utf-8") as out:
        for row in generate():
            out.write(json.dumps(row,sort_keys=True)+"\n")

if __name__=="__main__":
    main()
