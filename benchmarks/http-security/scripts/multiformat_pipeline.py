"""Synthetic loopback integration. No raw audit data printed."""
import json
import secrets
import subprocess
import sys
from pathlib import Path
from urllib.request import Request, build_opener, ProxyHandler
from waf_smoke import NoRedirect
from body_pipeline import COMPOSE
sys.path.insert(0,str(Path(__file__).resolve().parents[3]/"collector"))
from waf_evidence import extract
from http_detection import HTTPDetector

def multipart(name):
    return ('--abc\r\nContent-Disposition: form-data; name="'+name+'"\r\n\r\n1\r\n--abc--\r\n').encode()

def main():
    cases = [
        ("application/json",b'{"item":1}',b'{"item":[]}'),
        ("application/x-www-form-urlencoded",b"item=1",b"other=1"),
        ("application/xml",b"<item>1</item>",b"<other>1</other>"),
        ("multipart/form-data; boundary=abc",multipart("item"),multipart("other"))]
    opener=build_opener(ProxyHandler({}),NoRedirect())
    expected={}
    models={}
    for media,normal,changed in cases:
        model=HTTPDetector(secrets.token_bytes(32))
        # Training uses fixture metadata; holdout uses captured audit metadata.
        models[media]=(model,normal)
        for raw,state in ((normal,"typical"),(changed,"anomalous")):
            req=Request("http://127.0.0.1:8090/api/items",data=raw,headers={"Content-Type":media})
            with opener.open(req,timeout=5) as response:
                rid=response.headers["X-Request-ID"]
                if response.status!=204 or rid in expected:
                    raise RuntimeError("unexpected response")
                expected[rid]=(media,raw,state)
    output=subprocess.check_output(COMPOSE+["logs","--no-log-prefix","waf"],text=True,stderr=subprocess.DEVNULL)
    captured={}
    diagnostics=[]
    for line in output.splitlines():
        try:
            row=json.loads(line)
        except ValueError:
            continue
        if not isinstance(row,dict):
            continue
        e=extract(row)
        if not e or e["request_id"] not in expected:
            continue
        rid=e["request_id"]
        req=row["transaction"]["request"]
        headers=list(req["headers"].items())
        media=next((v for k,v in headers if k.lower()=="content-type"),None)
        if rid in captured or media!=expected[rid][0]:
            raise RuntimeError("audit correlation mismatch")
        body=req.get("body")
        if not isinstance(body,str) or body.encode()!=expected[rid][1]:
            diagnostics.append({"format":expected[rid][0].split(";")[0],"state":"missing" if body is None else "changed","expected_bytes":len(expected[rid][1]),"captured_bytes":len(body.encode()) if isinstance(body,str) else None})
            continue
        captured[rid]=(headers,body.encode())
    if diagnostics:
        print(json.dumps({"audit_fidelity_failures":diagnostics}),flush=True)
    if set(captured)!=set(expected):
        raise RuntimeError("incomplete capture")
    counts={}
    for rid,(media,raw,state) in expected.items():
        model,normal=models[media]
        headers,body=captured[rid]
        if state=="typical":
            for _ in range(20):
                model.train("/api/items","POST","/api/items",b"",headers,normal,approved=True)
            model.freeze()
        actual=model.evaluate("/api/items","POST","/api/items",b"",headers,body)["state"]
        if actual!=state:
            raise RuntimeError("unexpected classification")
        counts[state]=counts.get(state,0)+1
    print(json.dumps({"captured":len(captured),"formats":len(cases),"states":counts}))

if __name__=="__main__":
    main()
