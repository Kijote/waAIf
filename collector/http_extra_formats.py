"""Synthetic structural adapters; no raw text, filenames or file bytes emitted."""
import hashlib
import hmac
import re
import xml.etree.ElementTree as ET
from email import policy
from email.parser import BytesParser

def project_extra(body, content_type, key):
    if len(body) > 16384 or len(key) < 32 or len(content_type) > 512 or "\r" in content_type or "\n" in content_type:
        raise ValueError("input limit")
    nodes = []
    def ref(name):
        return hmac.new(key, b"extra:v1:" + name.encode("utf-8"), hashlib.sha256).hexdigest()
    def add(path, kind, **attrs):
        if len(nodes) >= 512 or len(path) > 24:
            raise ValueError("projection limit")
        nodes.append({"path":path,"type":kind,**attrs})
    media = content_type.split(";",1)[0].strip().lower()
    if media in ("application/xml","text/xml"):
        text = body.decode("utf-8", errors="strict")
        if re.search(r"<!\s*(DOCTYPE|ENTITY)", text, re.I) or "\x00" in text:
            raise ValueError("XML declarations forbidden")
        root = ET.fromstring(text)
        def walk(element, path, depth):
            if depth > 12:
                raise ValueError("XML depth")
            add(path,"element",count=len(element))
            for name in sorted(element.attrib):
                add(path+["attribute",ref(name)],"present")
            if element.text:
                add(path+["text"],"string",length_bucket=len(element.text).bit_length())
            for i, child in enumerate(element):
                walk(child,path+[ref(child.tag),i],depth+1)
        walk(root,[ref(root.tag)],0)
        return {"nodes":nodes}
    if media == "multipart/form-data":
        message = BytesParser(policy=policy.default).parsebytes(
            b"Content-Type: "+content_type.encode("ascii")+b"\r\nMIME-Version: 1.0\r\n\r\n"+body)
        if not message.is_multipart() or message.defects:
            raise ValueError("invalid multipart")
        for i, part in enumerate(message.iter_parts()):
            if i >= 128 or part.is_multipart() or part.defects or part.get_content_disposition() != "form-data":
                raise ValueError("invalid part")
            if part.get("Content-Transfer-Encoding") is not None:
                raise ValueError("unsupported transfer encoding")
            name = part.get_param("name",header="content-disposition")
            if not name:
                raise ValueError("missing part name")
            payload = part.get_payload(decode=True)
            if payload is None or part.defects:
                raise ValueError("invalid payload")
            add([ref(name),i],"file" if part.get_filename() is not None else "string",
                length_bucket=len(payload).bit_length())
        return {"nodes":nodes}
    raise ValueError("unsupported media")
