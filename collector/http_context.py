"""Bounded HTTP context projection; route shape is not a trusted route template."""
import hashlib
import hmac
import re
from collections import Counter

def context_features(path, headers, key):
    if len(key)<32 or len(path)>2048 or len(headers)>128 or not path.startswith("/") or "?" in path or "#" in path:
        raise ValueError("invalid context")
    def ref(domain, value):
        return hmac.new(key, domain+b":"+value.encode("utf-8"), hashlib.sha256).hexdigest()
    segments = path.split("/")[1:]
    if len(segments)>64:
        raise ValueError("route capacity")
    nodes = []
    for i, segment in enumerate(segments):
        kind = "empty" if not segment else "digits" if re.fullmatch(r"[0-9]+",segment) else "opaque"
        nodes.append({"path":["route",i],"type":kind,"length_bucket":len(segment).bit_length()})
    nodes.append({"path":["route","percent_encoded"],"type":"boolean","count":int("%" in path)})
    counts = Counter()
    cookies = Counter()
    total = 0
    for name,value in headers:
        total += len(name)+len(value)
        if total>16384 or "\r" in value or "\n" in value:
            raise ValueError("invalid headers")
        name = name.lower()
        if name in ("authorization","proxy-authorization","set-cookie"):
            continue
        counts[name]+=1
        if name=="cookie":
            for pair in value.split(";"):
                field, sep, _ = pair.strip().partition("=")
                if sep and re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+",field):
                    cookies[ref(b"cookie:v1",field)]+=1
                if sum(cookies.values())>128:
                    raise ValueError("cookie capacity")
    for name,count in sorted(counts.items()):
        nodes.append({"path":["header_count",ref(b"header:v1",name)],"type":"count","count":count})
    for name,count in sorted(cookies.items()):
        nodes.append({"path":["cookie_name",name],"type":"count","count":count})
    return nodes
