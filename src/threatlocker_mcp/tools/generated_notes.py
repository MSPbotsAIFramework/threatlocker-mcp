"""ThreatLocker settings for the common generated.py registrar (hooks), and the guard that checks the review."""
import json
import re

from . import generated_writes as _gw
from .generated_ops import OPS

_gw.apply(OPS)

UNTESTED = True

EXCLUDED = {op["name"]: op["review"]["desc"] for op in OPS if op.get("review") and op["status"] != "ready"}
EXCLUDED |= {op["name"]: "not reviewed" for op in OPS if op["status"] == "unreviewed"}

# Response keys that hold a password, token, secret, key, link or one-time code are never returned (CamelCase is matched
# case-sensitively inside the (?-i:...) groups).
DROP_PATTERN = (
    r"password|passwd|passphrase|token|secret|credential|auth_?key|install_?key|api_?key|private_?key|access_?key|license_?key|"
    r"(?:download|login|signin|sso|invite|reset|magic)_?(?:url|uri|link)|"
    r"(?:^|[_\-\s])(?:key|keys|pwd|otp)(?:$|[_\-\s])|"
    r"(?-i:^(?:[Kk]eys?|[Pp]wd|[Oo]tp)(?=[A-Z0-9_\-]|$)|[a-z0-9](?:Key|Keys|Pwd|Otp)(?![a-z]))"
)

_URLISH = re.compile(r"(?:^|[_\-\s])(?:url|uri|link|links)(?:$|[_\-\s])|(?-i:^(?:[Uu]rl|[Uu]ri|[Ll]inks?)(?=[A-Z0-9_\-]|$)|[a-z0-9](?:Url|Uri|Links?)(?![a-z]))", re.I)
_REVEAL_NAMES = frozenset(op["name"] for op in OPS if op.get("review") and op["path"][len("/portalapi/"):] in _gw.REVEALS)
MAX_CHARS = 24000


def _drop_urls(o):
    if isinstance(o, dict):
        return {k: _drop_urls(v) for k, v in o.items() if not _URLISH.search(str(k))}
    if isinstance(o, list):
        return [_drop_urls(v) for v in o]
    return o


def shape(op, kw, data):
    """Reveal tools return their answer as it is (size capped); other changing and restricted tools also lose link fields."""
    if op["name"] in _REVEAL_NAMES:
        text = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
        if len(text) > MAX_CHARS:
            return json.dumps({"truncated": True, "how_to_continue": _gw.PAGED_HINT, "partial": text[:MAX_CHARS]}, ensure_ascii=False)
        return text
    if op["cls"] == "read":
        return None
    from .generated import render
    return render(_drop_urls(data), frozenset(p["py"] for p in op["params"]))


def _error(message):
    return json.dumps({"error": {"code": "invalid_argument", "message": message, "retryable": False}})


async def guard(op, args, client):
    """Checks the required values of a reviewed operation before anything is sent."""
    review = op.get("review")
    if not review:
        return None
    missing = [p["wire"] for p in op["params"] if p["py"] in review["req_params"] and args.get(p["py"]) in (None, "")]
    if missing:
        return _error(f"Required: {', '.join(missing)}")
    problem = _gw._body_problem(review, args.get("body")) if (review["req_body"] or review["check"]) else None
    return _error(problem) if problem else None
