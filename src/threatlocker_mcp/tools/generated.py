"""Registrar for spec-generated tools (see generated_ops.py).

Every generated tool (reads included) is shipped switched off: it carries
_meta.requiresExplicitGrant=true and is listed and run only for requests that ask for it
(explicit.py). Without a check_grant callable none is registered at all.
Responses are trimmed. Write, delete and restricted-read tools carry the review in generated_writes.py and
are not registered until SERVED lists their class.
"""
import inspect
import json
from typing import Annotated, Any, Literal
from urllib.parse import quote, unquote

import httpx
from mcp.types import ToolAnnotations
from pydantic import Field

from . import explicit
from .generated_ops import OPS
from . import generated_ops as _gops
from . import generated_writes as _gw

_gw.apply(OPS)

# optional vendor-wide extra parameter on every tool, e.g. {"name": "organization_id", "kwarg": "organization_id", "desc": "..."};
# passed to client.request(<kwarg>=value) when set.
EXTRA_PARAM = getattr(_gops, "EXTRA_PARAM", None)

# Classes that are registered at all. The header that opens gated tools can be set by any caller (explicit.py), so it is
# no protection for tools that change data or return secrets: those stay out until something stronger decides (T-725).
SERVED = ("read",)

MAX_CHARS = 24000
MAX_ITEMS = 50
MAX_STR = 600
_PY = {"string": str, "integer": int, "number": float, "boolean": bool, "object": dict[str, Any]}


def error_envelope(code: str, message: str, retryable: bool = False, status: int | None = None) -> str:
    err = {"code": code, "message": message[:400], "retryable": retryable}
    if status is not None:
        err["http_status"] = status
    return json.dumps({"error": err}, ensure_ascii=False)


def slim(o: Any, depth: int = 0) -> Any:
    """Drop empty values, cap long strings and lists so responses stay small."""
    if isinstance(o, dict):
        out = {}
        for k, v in o.items():
            v = slim(v, depth + 1)
            if v is None or v == "" or v == [] or v == {}:
                continue
            out[k] = v
        return out
    if isinstance(o, list):
        items = [slim(v, depth + 1) for v in o[:MAX_ITEMS]]
        if len(o) > MAX_ITEMS:
            items.append({"_truncated": f"{len(o) - MAX_ITEMS} more items omitted"})
        return items
    if isinstance(o, str) and len(o) > MAX_STR:
        return o[:MAX_STR] + "…"
    return o


def _deep(prefix: str, v: Any, out: dict) -> None:
    """deepObject style: {"page": {"number": 2}} -> page[number]=2 (nested dicts recurse, lists repeat as key[]=...)."""
    if isinstance(v, dict):
        for k, x in v.items():
            if x is not None:
                _deep(f"{prefix}[{k}]", x, out)
    elif isinstance(v, bool):
        out[prefix] = "true" if v else "false"
    elif isinstance(v, (list, tuple)):
        out[prefix + "[]"] = [str(x) for x in v]
    else:
        out[prefix] = v


def _scrub(o: Any) -> Any:
    """Drop keys that hold a key, password or token, at any depth."""
    if isinstance(o, dict):
        return {k: _scrub(v) for k, v in o.items() if not _gw.SECRET_KEY.search(str(k))}
    if isinstance(o, list):
        return [_scrub(v) for v in o]
    return o


def render(data: Any, paged: bool = False) -> str:
    text = json.dumps(slim(data), ensure_ascii=False, separators=(",", ":"))
    if len(text) > MAX_CHARS:
        extra = {"how_to_continue": _gw.PAGED_HINT} if paged else {}
        text = json.dumps({"truncated": True, **extra, "partial": text[:MAX_CHARS]}, ensure_ascii=False)
    elif paged and "_truncated" in text:
        data = slim(data)
        if isinstance(data, dict):
            text = json.dumps({**data, "how_to_continue": _gw.PAGED_HINT}, ensure_ascii=False, separators=(",", ":"))
    return text


def _ann(op):
    cls, m = op["cls"], op["method"]
    if cls in ("read", "restricted_read"):
        return ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True)
    return ToolAnnotations(
        readOnlyHint=False,
        destructiveHint=m in ("DELETE", "PUT", "PATCH") or cls == "high_risk",
        idempotentHint=m in ("PUT", "DELETE"),
        openWorldHint=True,
    )


def _ptype(p):
    t = p["type"]
    if t == "array":
        if p.get("enum"):
            return list[Literal[tuple(p["enum"])]]
        return list[_PY.get(p["item"] or "string", str)]
    if p.get("enum") and t == "string":
        return Literal[tuple(p["enum"])]
    if p.get("enum") and t == "integer":
        return Literal[tuple(p["enum"])]
    return _PY.get(t, str)


def _build_fn(op, client_factory, check_grant, guard=None):
    gated = True  # every generated tool is off by default (lead supplement 2026-12-22 11:45), reads included
    is_write = op["cls"] in ("write", "high_risk")  # writes (incl. GET-typed writes) are sent once
    review = op.get("review")
    paged = bool(review) and not is_write
    sig = []
    for p in op["params"]:
        desc = p["desc"] or p["wire"]
        if p.get("enum"):
            desc = f"{desc} (one of: {', '.join(map(str, p['enum']))})"
        ann = Annotated[_ptype(p), Field(description=f"[{p['loc']}] {desc}")]
        if p["req"]:
            sig.append(inspect.Parameter(p["py"], inspect.Parameter.KEYWORD_ONLY, annotation=ann))
        else:
            sig.append(inspect.Parameter(p["py"], inspect.Parameter.KEYWORD_ONLY, default=None, annotation=ann | None))
    if EXTRA_PARAM and EXTRA_PARAM["name"] not in {p["py"] for p in op["params"]}:
        sig.append(inspect.Parameter(
            EXTRA_PARAM["name"], inspect.Parameter.KEYWORD_ONLY, default=None,
            annotation=Annotated[str, Field(description=EXTRA_PARAM["desc"])] | None))
    b = op["body"]
    if b:
        bt = {"json": dict[str, Any] | list[Any], "form": dict[str, Any], "multipart": dict[str, Any], "text": str}[b["kind"]]
        ann = Annotated[bt, Field(description=b["desc"] or "Request body")]
        if b["req"]:
            sig.append(inspect.Parameter("body", inspect.Parameter.KEYWORD_ONLY, annotation=ann))
        else:
            sig.append(inspect.Parameter("body", inspect.Parameter.KEYWORD_ONLY, default=None, annotation=ann | None))
    sig.sort(key=lambda x: x.default is not inspect.Parameter.empty)

    async def fn(**kw):
        if gated and (check_grant is None or check_grant(op["name"]) is not True):
            return error_envelope("unauthorized", "Explicit grant required")
        if review:
            missing = [p["wire"] for p in op["params"] if p["py"] in review["req_params"] and kw.get(p["py"]) in (None, "")]
            if missing:
                return error_envelope("invalid_argument", f"Required: {', '.join(missing)}")
            problem = _body_problem(review, kw.get("body"))
            if problem:
                return error_envelope("invalid_argument", problem)
        client = client_factory()
        if client is None:
            return error_envelope("not_configured", "No credentials configured for this vendor.")
        if guard is not None:  # vendor guardrails (allow-lists, protected targets) run BEFORE any vendor call
            denial = await guard(op, dict(kw), client)
            if denial is not None:
                return denial
        path, query, hdrs = op["path"], {}, {}
        for p in op["params"]:
            v = kw.get(p["py"])
            if v is None or p.get("local"):  # local params steer the client/guard and are never sent on the wire
                continue
            if isinstance(v, float) and v.is_integer():  # "number" params arrive as 5.0; send 5, not 5.0
                v = int(v)
            if p["loc"] == "path":
                s = str(v)
                if p.get("ns"):  # "ID or URL-encoded path": 'group/project' and pre-encoded 'group%2Fproject' are both sent encoded exactly once
                    s = unquote(s) if "%" in s else s
                    if any(seg in ("", ".", "..") for seg in s.split("/")):
                        return error_envelope("invalid_argument", f"Invalid value for {p['wire']}")
                    path = path.replace("{" + p["wire"] + "}", quote(s, safe=""))
                    continue
                if s in ("", ".", "..") or ("/" in s and not p.get("slash")) or (p.get("slash") and any(seg in (".", "..") for seg in s.split("/"))):
                    return error_envelope("invalid_argument", f"Invalid value for {p['wire']}")
                path = path.replace("{" + p["wire"] + "}", quote(s, safe="/" if p.get("slash") else ""))
            elif p["loc"] == "header":
                hdrs[p["wire"]] = str(v)
            else:
                if isinstance(v, bool):
                    v = "true" if v else "false"
                elif isinstance(v, list):
                    v = ["true" if x is True else "false" if x is False else x for x in v]  # array of boolean -> true/false, not True/False
                    if p.get("csv"):
                        v = ",".join(str(x) for x in v)
                if isinstance(v, dict):
                    _deep(p["wire"], v, query)
                    continue
                query[p["wire"]] = v
        body = kw.get("body")
        kwargs: dict[str, Any] = {"params": query or None}
        if hdrs:
            kwargs["headers"] = hdrs
        if EXTRA_PARAM and kw.get(EXTRA_PARAM["name"]) is not None and EXTRA_PARAM["name"] not in {p["py"] for p in op["params"]}:
            kwargs[EXTRA_PARAM["kwarg"]] = kw[EXTRA_PARAM["name"]]
        if op.get("scopes"):
            kwargs["scopes"] = op["scopes"]
        if review and review.get("create"):
            kwargs["empty_unknown"] = True  # a create must answer with the new record; an empty 200 is an unknown outcome
        kwargs["side_effect"] = is_write  # a write is never retried and reports an unknown outcome; a read POST is a read
        if guard is not None and op.get("g"):
            kwargs["op"] = op
            kwargs["args"] = dict(kw)
        if b and body is not None:
            if b["kind"] == "json":
                kwargs["json_body"] = body
                if b.get("ct") and b["ct"] != "application/json" and not b["ct"].startswith("text/json"):
                    kwargs["headers"] = {**kwargs.get("headers", {}), "Content-Type": b["ct"]}  # e.g. application/json-patch+json
            elif b["kind"] == "form":
                kwargs["form_body"] = body
            elif b["kind"] == "multipart":
                kwargs["multipart_body"] = body
            else:
                kwargs.update(content=body, content_type=b["ct"])
        try:
            data = await client.request(op["method"], path, **kwargs)
        except httpx.HTTPError:
            if is_write:
                return error_envelope("upstream_error", "The change may have been carried out already. Check the current state before sending it again.")
            return error_envelope("upstream_error", "Network error calling the vendor API.", op["method"] == "GET")
        except Exception as exc:  # vendor client errors carry status_code
            st = getattr(exc, "status_code", None)
            if st is None:
                raise
            code = {400: "invalid_argument", 401: "unauthorized", 403: "unauthorized", 404: "not_found",
                    409: "conflict", 422: "invalid_argument", 429: "rate_limited"}.get(st, "upstream_error")
            if getattr(exc, "_code", None) and callable(getattr(exc, "to_envelope", None)):
                return exc.to_envelope()  # vendor error with an explicit, actionable code (e.g. delegation not configured)
            if is_write:  # the client already says whether the change may have run; only a 429 is safe to repeat
                return error_envelope(code, getattr(exc, "message", None) or str(exc), st == 429, st)
            return error_envelope(code, str(exc), op["method"] == "GET" and (st == 429 or st >= 500), st)
        if data is None:
            return json.dumps({"ok": True})
        return render(_scrub(data) if review else data, paged)

    fn.__signature__ = inspect.Signature(sig, return_annotation=str)
    fn.__annotations__ = {q.name: q.annotation for q in sig} | {"return": str}  # fastmcp>=2 reads annotations, not __signature__
    fn.__name__ = op["name"]
    fn.__doc__ = op["summary"] or op["name"]
    return fn


def _body_problem(review, body):
    """What is wrong with the request body for a reviewed operation, or None."""
    need = review["req_body"]
    if need:
        if not isinstance(body, dict):
            return "body must be a JSON object with: " + ", ".join(need)
        absent = [k for k in need if body.get(k) in (None, "", [])]
        if absent:
            return "body needs: " + ", ".join(absent)
    check = review["check"]
    if check and body is not None:
        return check(body)
    if check and body is None:
        return "body is required"
    return None


def _add_tool(mcp, fn, **kw):
    """mcp<2 FastMCP.add_tool(fn, **kw); standalone fastmcp>=2 needs a Tool object."""
    if "name" in inspect.signature(mcp.add_tool).parameters:  # mcp.server.fastmcp; fastmcp 2.x also has _tool_manager but takes a Tool
        mcp.add_tool(fn, **kw)
    else:
        from fastmcp.tools import Tool
        mcp.add_tool(Tool.from_function(fn, **kw))


def register(mcp, client_factory, *, check_grant=None, existing=(), guard=None, served=SERVED):
    for op in OPS:
        if op["name"] in existing:
            continue
        if op["cls"] not in served:
            continue
        if op["status"] != "ready":
            continue  # secrets, unknown content, broken or duplicated operations stay out, and so does anything not reviewed
        if check_grant is None:
            continue  # all generated tools (reads too) are only registered behind the grant gate
        if op.get("g") and guard is None:
            continue  # guarded ops are never exposed without their guardrail hook (fail closed)
        gated = True
        meta = {"category": "generated", "tags": ["generated", op["cls"]], "requiresExplicitGrant": gated}
        if op["cls"] == "read":
            note = ""
        else:
            kind = {"restricted_read": "sensitive data", "write": "changes data",
                    "high_risk": "deletes data" if op["method"] == "DELETE" else "high risk, changes data"}[op["cls"]]
            note = f" [{kind}] {_gw.NOT_TESTED}"
        _add_tool(
            mcp,
            _build_fn(op, client_factory, check_grant, guard),
            name=op["name"],
            description=(op["summary"] or op["name"]) + f" ({op['method']} {op['path']})" + note,
            annotations=_ann(op),
            meta=meta,
        )
    if check_grant is not None:
        explicit.install(mcp, [op["name"] for op in OPS if op["name"] not in existing and op["cls"] in served and op["status"] == "ready"])
