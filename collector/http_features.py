"""Shared feature representation; preserves format and location boundaries."""

def features(envelope):
    if envelope.get("schema_version") != 1:
        raise ValueError("unsupported schema")
    out = []
    def add(path, kind, **attributes):
        if len(out) >= 1024:
            raise ValueError("feature capacity")
        out.append({"path": path, "type": kind, **attributes})
    def pairs(projection, prefix):
        counts = {}
        for field in projection["fields"]:
            ref = field["ref"]
            index = counts.get(ref, 0)
            counts[ref] = index + 1
            add(prefix + [ref, index], field["type"],
                length_bucket=field["length_bucket"])
        add(prefix + ["duplicates"], "count", count=projection["duplicate_count"])
    for ref in sorted(set(envelope["header_refs"])):
        add(["header", ref], "present")
    add(["cookie_headers"], "count", count=envelope["cookie_header_count"])
    pairs(envelope["query"], ["query"])
    body = envelope["body"]
    if body["state"] == "parsed":
        if body["format"] in ("json", "xml", "multipart"):
            for node in body["projection"]["nodes"]:
                add(["body", body["format"]] + node["path"], node["type"],
                    **{k:v for k,v in node.items() if k not in ("path","type")})
        elif body["format"] == "form":
            pairs(body["projection"], ["body", "form"])
        else:
            raise ValueError("unsupported projection")
    return {"schema_version": 1, "method": envelope["method"],
            "body_state": body["state"], "nodes": out}
