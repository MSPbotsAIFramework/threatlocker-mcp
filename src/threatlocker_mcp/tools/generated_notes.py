"""ThreatLocker settings for the common generated.py registrar (hooks), and the guard that checks the review."""
import json
import re

from . import generated_writes as _gw
from .generated_ops import OPS

OPS.extend(_gw.extra_ops(OPS[0]))
_gw.apply(OPS)

UNTESTED = True

EXCLUDED = {op["name"]: op["review"]["desc"] for op in OPS if op.get("review") and op["status"] != "ready"}
EXCLUDED |= {op["name"]: "not reviewed" for op in OPS if op["status"] == "unreviewed"}

# Response keys that hold a password, token, secret, key, link or one-time code are never returned. slim() matches this
# against the lower-cased key, so it lists the names instead of looking for CamelCase words.
_KEY_OWNERS = ("auth|install|api|private|access|license|licence|session|enrollment|encryption|recovery|bitlocker|secure|signing|ssh|"
               "hmac|cert|crypto|psk|wifi|vpn|computer|organization|organisation|group|proxy|agent|registration|client|master|shared|secret|service|user|admin")
DROP_PATTERN = (
    r"password|passwd|passphrase|pwd|token|secret|credential|bearer|"
    r"(?:proxy|admin|user|ftp|smtp|db|sql|bind|login)_?(?:pass|auth)$|^pass$|^passcode$|"
    r"(?:download|login|signin|sso|invite|reset|magic)_?(?:url|uri|link)|"
    r"^pin$|salt$|^auth$|^authorization$|(?:unlock|uninstall|install|mfa|onetime|one_time)_?code$|key_?(?:string|data|material)$|"
    r"(?:^|_)(?:key|keys|otp)(?:_|$)|otp$|(?:" + _KEY_OWNERS + r")_?keys?$"
)

_URLISH = re.compile(r"(?:^|[_\-\s])(?:url|uri|link|links)(?:$|[_\-\s])|(?-i:^(?:[Uu]rl|[Uu]ri|[Ll]inks?)(?=[A-Z0-9_\-]|$)|[a-z0-9](?:Url|Uri|Links?)$)", re.I)
_PAIR_KEYS = frozenset(("key", "name", "label", "fieldname", "field_name", "setting", "settingname", "setting_name", "property",
                        "propertyname", "property_name", "attribute", "variable", "variablename", "parameter", "param", "paramname", "title", "field", "auditfield", "k", "parametername", "parameter_name"))
_PAIR_VALUES = frozenset(("value", "display", "data", "content", "text", "old_value", "new_value", "val", "v", "values", "valuestring"))
_SECRET = re.compile(DROP_PATTERN, re.I)
OVERWRITES = frozenset(op["name"] for op in OPS if op["path"][len("/portalapi/"):] in (
    "Tag/TagUpdate", "RingfencePolicy/ConvertLegacyRingfencePolicy/{applicationId}", "ApprovalRequest/ApprovalRequestUpdateForTakeOwnership"))
_REVEAL_NAMES = frozenset(op["name"] for op in OPS if op.get("review") and op["path"][len("/portalapi/"):] in _gw.REVEALS)
MAX_CHARS = 24000


def _drop_urls(o):
    if isinstance(o, dict):
        return {k: _drop_urls(v) for k, v in o.items() if not _URLISH.search(str(k))}
    if isinstance(o, list):
        return [_drop_urls(v) for v in o]
    return o


def _drop_pairs(o):
    """{"key": "ProxyPassword", "value": "x"}: the value of a pair whose name is a secret is dropped, whatever the field names are."""
    if isinstance(o, dict):
        named = any((str(k).lower() in _PAIR_KEYS or str(k).lower().endswith("name")) and isinstance(v, str) and _SECRET.search(re.sub(r"[\s-]+", "_", v.strip()).lower())
                    for k, v in o.items())
        return {k: _drop_pairs(v) for k, v in o.items()
                if not (named and (str(k).lower() in _PAIR_VALUES or str(k).lower().endswith("value")))}
    if isinstance(o, list):
        return [_drop_pairs(v) for v in o]
    return o


def shape(op, kw, data):
    """Reveal tools return their answer as it is (size capped); the others lose secret pairs, and (unless plain reads) link fields."""
    if op["name"] in _REVEAL_NAMES:
        text = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
        if len(text) > MAX_CHARS:
            return json.dumps({"truncated": True, "note": "Cut short: the answer is longer than the size limit and this tool has no paging.", "partial": text[:MAX_CHARS]}, ensure_ascii=False)
        return text
    from .generated import render
    data = _drop_pairs(data)
    if op["cls"] != "read":
        data = _drop_urls(data)
    return render(data, frozenset(p["py"] for p in op["params"]))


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
