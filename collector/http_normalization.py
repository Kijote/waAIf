"""Local synthetic HTTP evidence adapter; never emits raw values."""
import hashlib
import hmac
import re
import xml.etree.ElementTree as ET
from urllib.parse import parse_qsl
from http_extra_formats import project_extra
from structural_evidence import project_structure, KNOWN_FIELDS

MAX_BYTES = 16384
MAX_FIELDS = 128
SENSITIVE = KNOWN_FIELDS | {"set-cookie", "proxy-authorization", "access_token", "refresh_token"}

def normalize(*, key, method, query=b"", headers=(), body=b""):
    if len(key) < 32 or method not in ("GET","POST","PUT","PATCH","DELETE","HEAD","OPTIONS"):
        raise ValueError("invalid key or method")
    if len(query) + len(body) > MAX_BYTES or len(headers) > MAX_FIELDS:
        raise ValueError("input limit")
    def ref(domain, name):
        return hmac.new(key, domain + b":" + name.encode("utf-8"), hashlib.sha256).hexdigest()
    def fields(raw, domain):
        if re.search(rb"%(?![0-9a-fA-F]{2})", raw):
            raise ValueError("invalid percent encoding")
        pairs = parse_qsl(raw.decode("ascii"), keep_blank_values=True,
                          strict_parsing=True, errors="strict", max_num_fields=MAX_FIELDS)
        seen = set()
        result = []
        duplicates = 0
        for name, value in pairs:
            if name in seen:
                duplicates += 1
            seen.add(name)
            if name.casefold() not in SENSITIVE:
                result.append({"ref": ref(domain, name), "type": "string",
                               "length_bucket": min(16, len(value).bit_length())})
        return {"fields": result, "duplicate_count": duplicates}
    content_types = []
    header_refs = []
    cookie_count = 0
    total = 0
    for name, value in headers:
        total += len(name) + len(value)
        if total > MAX_BYTES or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name):
            raise ValueError("invalid headers")
        if "\r" in value or "\n" in value:
            raise ValueError("invalid header value")
        name = name.lower()
        if name == "content-type":
            content_types.append(value)
        if name == "cookie":
            cookie_count += 1
        if name not in SENSITIVE:
            header_refs.append(ref(b"header:v1", name))
    result = {"schema_version": 1, "method": method,
              "header_refs": header_refs, "cookie_header_count": cookie_count,
              "query": fields(query, b"query:v1"), "body": {"state": "absent"}}
    if len(content_types) > 1:
        result["body"] = {"state": "ambiguous_content_type"}
    elif body:
        media = content_types[0].split(";",1)[0].strip().lower() if content_types else ""
        try:
            if media == "application/json":
                result["body"] = {"state": "parsed", "format": "json",
                                  "projection": project_structure(body, key)}
            elif media == "application/x-www-form-urlencoded":
                result["body"] = {"state": "parsed", "format": "form",
                                  "projection": fields(body, b"form:v1")}
            elif media in ("application/xml", "text/xml", "multipart/form-data"):
                result["body"] = {"state": "parsed", "format": "multipart" if media.startswith("multipart") else "xml",
                                  "projection": project_extra(body, content_types[0], key)}
            else:
                result["body"] = {"state": "unsupported", "size_bucket": len(body).bit_length()}
        except (ValueError, UnicodeError, RecursionError, ET.ParseError):
            result["body"] = {"state": "invalid"}
    return result
