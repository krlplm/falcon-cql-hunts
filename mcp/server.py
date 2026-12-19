#!/usr/bin/env python3
"""Read-only MCP server for the falcon-cql-hunts collection.

Speaks JSON-RPC 2.0 over stdio (newline-delimited messages) using only the
Python standard library. Data comes from docs/hunts.json, the hunt files under
hunts/, and docs/CQL-REFERENCE.md. Nothing is written to disk and no network
connections are made. Diagnostics, if any, go to stderr; stdout carries only
JSON-RPC responses.

Run:  python3 mcp/server.py
"""
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HUNTS_JSON = os.path.join(ROOT, "docs", "hunts.json")
HUNTS_DIR = os.path.join(ROOT, "hunts")
REFERENCE = os.path.join(ROOT, "docs", "CQL-REFERENCE.md")

SERVER_NAME = "falcon-cql-hunts"
SERVER_VERSION = "1.0.0"
SUPPORTED_PROTOCOLS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
DEFAULT_PROTOCOL = "2024-11-05"

READ_ONLY = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}


# ---------------------------------------------------------------- data access

def load_index():
    """Load docs/hunts.json fresh on every call so daily additions are picked up."""
    with open(HUNTS_JSON, encoding="utf-8") as fh:
        return json.load(fh)


def load_reference():
    with open(REFERENCE, encoding="utf-8") as fh:
        return fh.read()


def category_names(data):
    return {c["key"]: c.get("name", c["key"]) for c in data.get("categories", [])}


def haystack(h, names):
    return " ".join([
        h.get("id", ""), h.get("title", ""), h.get("category", ""),
        names.get(h.get("category", ""), ""), h.get("summary", ""),
        h.get("attack_text", ""), " ".join(h.get("attack", [])),
        " ".join(h.get("cves", [])), h.get("platform", ""),
        h.get("source", ""), h.get("query", ""),
    ]).lower()


def summary_view(h, names):
    return {
        "id": h.get("id"),
        "title": h.get("title"),
        "category": h.get("category"),
        "category_name": names.get(h.get("category"), h.get("category")),
        "date": h.get("date"),
        "attack": h.get("attack", []),
        "cves": h.get("cves", []),
        "platform": h.get("platform", ""),
        "type": h.get("type", ""),
        "file": h.get("path"),
        "summary": h.get("summary", ""),
    }


# ---------------------------------------------------------------- validation

class ToolError(Exception):
    pass


def opt_str(args, name):
    v = args.get(name)
    if v is None:
        return ""
    if not isinstance(v, str):
        raise ToolError("Argument '%s' must be a string." % name)
    return v.strip()


def check_unknown(args, allowed):
    unknown = sorted(set(args) - set(allowed))
    if unknown:
        raise ToolError("Unknown argument(s): %s. Allowed: %s." % (", ".join(unknown), ", ".join(allowed) or "none"))


# ---------------------------------------------------------------- tools

def tool_search_hunts(args):
    check_unknown(args, ["query", "category", "cve", "attack", "platform", "limit"])
    query = opt_str(args, "query")
    category = opt_str(args, "category")
    cve = opt_str(args, "cve")
    attack = opt_str(args, "attack")
    platform = opt_str(args, "platform")
    limit = args.get("limit", 15)
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise ToolError("Argument 'limit' must be an integer.")
    limit = max(1, min(limit, 50))

    data = load_index()
    names = category_names(data)
    hunts = data["hunts"]
    if category:
        c = category.lower()
        keys = {k.lower(): k for k in names}
        by_name = {v.lower(): k for k, v in names.items()}
        key = keys.get(c) or by_name.get(c) or keys.get(c.replace("hunts/", "").strip("/"))
        if not key:
            raise ToolError("Unknown category '%s'. Valid categories: %s." % (category, ", ".join(names)))
        hunts = [h for h in hunts if h.get("category") == key]
    if cve:
        needle = cve.upper()
        hunts = [h for h in hunts if any(needle in x.upper() for x in h.get("cves", []))]
    if attack:
        t = attack.upper()
        if not t.startswith("T"):
            t = "T" + t
        def att_match(a):
            a = a.upper()
            if "." in t:
                return a == t
            return a == t or a.startswith(t + ".")
        hunts = [h for h in hunts if any(att_match(a) for a in h.get("attack", []))]
    if platform:
        hunts = [h for h in hunts if platform.lower() in h.get("platform", "").lower()]
    terms = [(a or b).lower() for a, b in re.findall(r'"([^"]+)"|(\S+)', query)]
    for term in terms:
        hunts = [h for h in hunts if term in haystack(h, names)]

    return {
        "total_matches": len(hunts),
        "returned": min(len(hunts), limit),
        "results": [summary_view(h, names) for h in hunts[:limit]],
        "hint": "Call get_hunt with an id or file path to read the full hunt, including the CQL query.",
    }


def _safe_hunt_path(rel):
    """Resolve a repo-relative hunt path and make sure it stays inside hunts/."""
    rel = rel.replace("\\", "/")
    if rel.startswith("/") or re.match(r"^[A-Za-z]:", rel) or "\x00" in rel:
        raise ToolError("Rejected: path must be relative to the repository (hunts/<category>/<file>.md).")
    parts = [p for p in rel.split("/") if p not in ("", ".")]
    if ".." in parts:
        raise ToolError("Rejected: path traversal ('..') is not allowed.")
    if not parts or parts[0] != "hunts":
        raise ToolError("Rejected: path must start with 'hunts/'.")
    if not rel.lower().endswith(".md"):
        raise ToolError("Rejected: only .md hunt files can be read.")
    hunts_real = os.path.realpath(HUNTS_DIR)
    target = os.path.realpath(os.path.join(ROOT, *parts))
    if os.path.commonpath([hunts_real, target]) != hunts_real or target == hunts_real:
        raise ToolError("Rejected: resolved path is outside hunts/.")
    return target, "/".join(parts)


def tool_get_hunt(args):
    check_unknown(args, ["hunt_id"])
    ident = opt_str(args, "hunt_id")
    if not ident:
        raise ToolError("Argument 'hunt_id' is required (a hunt ID such as CTI-YYYYMMDD-<topic>-NN or a path hunts/<category>/<file>.md).")
    data = load_index()
    hunts = data["hunts"]
    match = None
    if "/" in ident or "\\" in ident or ident.lower().endswith(".md"):
        candidate = ident
        if "/" not in ident and "\\" not in ident:
            found = [h for h in hunts if os.path.basename(h["path"]).lower() == ident.lower()]
            if not found:
                raise ToolError("No hunt file named '%s'." % ident)
            candidate = found[0]["path"]
        target, rel = _safe_hunt_path(candidate)
        match = next((h for h in hunts if h["path"] == rel), None)
    else:
        match = next((h for h in hunts if h["id"].lower() == ident.lower()), None)
        if match is None:
            raise ToolError("No hunt with ID '%s'. Use search_hunts to find hunt IDs." % ident)
        target, rel = _safe_hunt_path(match["path"])
    if not os.path.isfile(target):
        raise ToolError("Hunt file '%s' was not found." % rel)
    with open(target, encoding="utf-8") as fh:
        content = fh.read()
    header = {"file": rel}
    if match:
        header.update({"id": match["id"], "title": match["title"], "category": match["category"]})
    return {"meta": header, "content": content, "_text": content}


HEADING_RE = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")
FENCE_RE = re.compile(r"^(" + chr(96) + r"{3,}|~{3,})")


def reference_sections(text):
    """Return (lines, [[level, title, start_line, end_line], ...]) for headings outside code fences."""
    lines = text.split("\n")
    heads = []
    fence = None
    for i, line in enumerate(lines):
        s = line.lstrip()
        m = FENCE_RE.match(s)
        if m:
            tok = m.group(1)[0]
            if fence is None:
                fence = tok
            elif fence == tok:
                fence = None
            continue
        if fence is not None:
            continue
        h = HEADING_RE.match(line)
        if h and len(h.group(1)) <= 3:
            heads.append([len(h.group(1)), h.group(2), i, len(lines)])
    for idx, hd in enumerate(heads):
        for nxt in heads[idx + 1:]:
            if nxt[0] <= hd[0]:
                hd[3] = nxt[2]
                break
    return lines, heads


def section_number(title):
    m = re.match(r"^(\d+(?:\.\d+)*)\.?\s", title + " ")
    return m.group(1) if m else None


def tool_get_cql_reference(args):
    check_unknown(args, ["section", "query"])
    section = opt_str(args, "section")
    query = opt_str(args, "query")
    text = load_reference()
    lines, heads = reference_sections(text)

    if not section and not query:
        toc = []
        for level, title, start, end in heads:
            if level == 1:
                continue
            toc.append({"level": level, "number": section_number(title), "heading": title, "lines": end - start})
        intro_end = next((h[2] for h in heads if h[0] == 2), len(lines))
        return {
            "document": "docs/CQL-REFERENCE.md",
            "intro": "\n".join(lines[:intro_end]).strip(),
            "sections": toc,
            "hint": "Pass section (a number such as '2.6' or '7', or a heading keyword such as 'joins') to read one section, or query to search for a keyword.",
        }

    result = {"document": "docs/CQL-REFERENCE.md"}
    if section:
        want = section.lstrip("\u00a7").strip().rstrip(".")
        chosen = None
        if re.match(r"^\d+(\.\d+)*$", want):
            chosen = next((h for h in heads if section_number(h[1]) == want), None)
        if chosen is None:
            w = want.lower()
            pick = [h for h in heads if h[1].lower() == w] or [h for h in heads if w in h[1].lower()]
            if not pick:
                raise ToolError("No section matches '%s'. Call get_cql_reference with no arguments for the table of contents." % section)
            chosen = pick[0]
        level, title, start, end = chosen
        result["section"] = {"heading": title, "number": section_number(title), "content": "\n".join(lines[start:end]).strip()}
        if not re.match(r"^\d", want):
            others = [h[1] for h in heads if h is not chosen and want.lower() in h[1].lower()]
            if others:
                result["section"]["other_matching_headings"] = others[:10]

    if query:
        q = query.lower()
        hits = []
        current = None
        hset = {h[2]: h[1] for h in heads}
        for i, line in enumerate(lines):
            if i in hset:
                current = hset[i]
            if q in line.lower():
                hits.append({"line": i + 1, "section": current, "text": line.strip()})
        result["query"] = query
        result["total_matches"] = len(hits)
        result["matches"] = hits[:40]
        if len(hits) > 40:
            result["note"] = "Showing the first 40 matching lines; narrow the query or request a section."
    return result


def tool_list_categories(args):
    check_unknown(args, [])
    data = load_index()
    hunts = data["hunts"]
    out = []
    for c in data.get("categories", []):
        out.append({
            "key": c["key"],
            "name": c.get("name", c["key"]),
            "folder": "hunts/%s/" % c["key"],
            "hunt_count": sum(1 for h in hunts if h.get("category") == c["key"]),
        })
    known = {c["key"] for c in data.get("categories", [])}
    for k in sorted({h.get("category") for h in hunts} - known - {None}):
        out.append({"key": k, "name": k, "folder": "hunts/%s/" % k,
                    "hunt_count": sum(1 for h in hunts if h.get("category") == k)})
    return {"total_hunts": len(hunts), "categories": out}


TOOLS = [
    {
        "name": "search_hunts",
        "title": "Search hunts",
        "description": "Search the CrowdStrike Falcon CQL hunt collection by free text (matched across hunt ID, title, description, ATT&CK, CVE, platform, source and the CQL query), category, CVE, ATT&CK technique and platform. Returns matching hunts with id, title, category, date, ATT&CK, CVEs, platform, file path and summary. Read-only.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Free-text terms; all must match (case-insensitive). Use quotes for a phrase."},
                "category": {"type": "string", "description": "Category key or name, e.g. cve, windows, linux-macos, identity-cloud, network-edge, malware-ttps."},
                "cve": {"type": "string", "description": "CVE ID or prefix, e.g. CVE-2025-55182 or CVE-2026."},
                "attack": {"type": "string", "description": "MITRE ATT&CK technique, e.g. T1059 (includes sub-techniques) or T1059.001."},
                "platform": {"type": "string", "description": "Platform substring, e.g. Win, Lin, Mac."},
                "limit": {"type": "integer", "description": "Maximum results to return (default 15, max 50).", "minimum": 1, "maximum": 50, "default": 15},
            },
            "additionalProperties": False,
        },
        "annotations": dict(READ_ONLY, title="Search hunts"),
    },
    {
        "name": "get_hunt",
        "title": "Get hunt",
        "description": "Return the full markdown of one hunt file (metadata, description, CQL query, tuning, validation, triage and limitations). Accepts a hunt ID (CTI-YYYYMMDD-<topic>-NN) or a relative path such as hunts/cve/<file>.md. Paths outside hunts/ and path traversal are rejected. Read-only.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "hunt_id": {"type": "string", "description": "Hunt ID (e.g. CTI-20261209-clickfix-opencode-02) or relative path under hunts/."},
            },
            "required": ["hunt_id"],
            "additionalProperties": False,
        },
        "annotations": dict(READ_ONLY, title="Get hunt"),
    },
    {
        "name": "list_categories",
        "title": "List categories",
        "description": "List the hunt categories with their folders and current hunt counts, computed from docs/hunts.json. Read-only.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "annotations": dict(READ_ONLY, title="List categories"),
    },
    {
        "name": "get_cql_reference",
        "title": "Get CQL reference",
        "description": "Read the CQL reference guide (docs/CQL-REFERENCE.md). With no arguments, returns the introduction and table of contents. Pass section (number like '2.6' or '7', or heading keyword like 'joins') to read one section, and/or query to find lines containing a keyword. Read-only.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "section": {"type": "string", "description": "Section number (e.g. '3', '2.6') or heading keyword (e.g. 'joins', 'pitfalls')."},
                "query": {"type": "string", "description": "Keyword to search for inside the reference; returns matching lines with their section."},
            },
            "additionalProperties": False,
        },
        "annotations": dict(READ_ONLY, title="Get CQL reference"),
    },
]
HANDLERS = {
    "search_hunts": tool_search_hunts,
    "get_hunt": tool_get_hunt,
    "list_categories": tool_list_categories,
    "get_cql_reference": tool_get_cql_reference,
}


# ---------------------------------------------------------------- JSON-RPC

def send(msg):
    sys.stdout.write(json.dumps(msg, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def reply(mid, result):
    send({"jsonrpc": "2.0", "id": mid, "result": result})


def error(mid, code, message):
    send({"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}})


def tool_result(payload, is_error=False):
    text = payload.pop("_text", None) if isinstance(payload, dict) else None
    if text is None:
        text = json.dumps(payload, ensure_ascii=False, indent=2)
    return {"content": [{"type": "text", "text": text}], "isError": is_error}


def handle(msg):
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
        mid = msg.get("id") if isinstance(msg, dict) else None
        error(mid, -32600, "Invalid Request")
        return
    method = msg["method"]
    if "id" not in msg:
        return  # notifications: notifications/initialized, notifications/cancelled, ...
    mid = msg.get("id")
    params = msg.get("params") or {}

    if method == "initialize":
        requested = params.get("protocolVersion") if isinstance(params, dict) else None
        version = requested if requested in SUPPORTED_PROTOCOLS else DEFAULT_PROTOCOL
        reply(mid, {
            "protocolVersion": version,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            "instructions": "Read-only access to the falcon-cql-hunts collection: search hunts, read hunt files, list categories, and read sections of the CQL reference. Hunts are leads, not tuned detections.",
        })
    elif method == "ping":
        reply(mid, {})
    elif method == "tools/list":
        reply(mid, {"tools": TOOLS})
    elif method == "tools/call":
        if not isinstance(params, dict):
            error(mid, -32602, "Invalid params")
            return
        name = params.get("name")
        args = params.get("arguments") or {}
        if name not in HANDLERS:
            error(mid, -32602, "Unknown tool: %s" % name)
            return
        if not isinstance(args, dict):
            reply(mid, tool_result({"error": "arguments must be an object"}, True))
            return
        try:
            reply(mid, tool_result(HANDLERS[name](args)))
        except ToolError as exc:
            reply(mid, tool_result({"error": str(exc)}, True))
        except (OSError, ValueError, KeyError) as exc:
            print("tool error: %r" % (exc,), file=sys.stderr)
            reply(mid, tool_result({"error": "Internal error while reading repository data: %s" % type(exc).__name__}, True))
    else:
        error(mid, -32601, "Method not found: %s" % method)


def main():
    sys.dont_write_bytecode = True
    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue
        try:
            msg = json.loads(raw)
        except ValueError:
            error(None, -32700, "Parse error")
            continue
        items = msg if isinstance(msg, list) else [msg]
        for item in items:
            try:
                handle(item)
            except Exception as exc:  # keep the server alive on unexpected errors
                print("unexpected error: %r" % (exc,), file=sys.stderr)
                if isinstance(item, dict) and "id" in item:
                    error(item.get("id"), -32603, "Internal error")


if __name__ == "__main__":
    try:
        main()
    except (BrokenPipeError, KeyboardInterrupt):
        pass
