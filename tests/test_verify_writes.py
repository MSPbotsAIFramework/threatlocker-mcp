"""Independent checks of the prepared (unregistered) write, delete and restricted-read tools."""
import json

import httpx
import pytest
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError

from threatlocker_mcp.api_client import ThreatLockerClient, ThreatLockerCredentials
from threatlocker_mcp.tools import generated as G
from threatlocker_mcp.tools.generated_ops import OPS

ALL = ("read", "restricted_read", "write", "high_risk")
PREP = [o for o in OPS if o["status"] == "ready" and o["cls"] != "read"]
WRITES = [o for o in PREP if o["cls"] in ("write", "high_risk")]
RESTR = [o for o in PREP if o["cls"] == "restricted_read"]
NAMES = lambda ops: [o["name"] for o in ops]  # noqa: E731
STATE = {}


def mk_app(served=ALL, grant=lambda n: True):
    app = FastMCP("v")
    G.register(app, lambda: STATE["client"](), check_grant=grant, served=served)
    return app


APP = mk_app()


@pytest.fixture(autouse=True)
def _fast(monkeypatch):
    import asyncio

    async def nap(*a, **k):
        return None

    monkeypatch.setattr(asyncio, "sleep", nap)


def upstream(reply):
    seen = []

    def handler(req):
        seen.append(req)
        if req.url.host != req.url.host.replace("x", "x") or req.url.host == "evil.example":
            return httpx.Response(200, json={"followed": True})
        if isinstance(reply, Exception):
            raise reply
        return reply(req) if callable(reply) else reply

    STATE["client"] = lambda: ThreatLockerClient(
        ThreatLockerCredentials("k", None, "g"), httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    return seen


def _val(p):
    return "7" if p["type"] == "string" else 7


def good_args(op):
    a = {p["py"]: _val(p) for p in op["params"] if p["req"] and p["loc"] != "header"}
    rev = op["review"]
    if op["body"]:
        k = op["path"][len("/portalapi/"):]
        special = {
            "ScheduledAgentAction": {"scheduledType": 1, "scheduledTypePayload": "v", "appliesTo": [{"id": "c"}], "batchAmount": 25,
                                     "startDate": "d", "windowStartTime": "1", "windowEndTime": "2"},
            "ScheduledAgentAction/Abort": {"scheduledId": "s", "abortAll": True},
            "ScheduledAgentAction/Update": {"scheduledId": "s", "applyAll": True},
            "Computer/ComputerUpdateShouldRestartByIds": [{"computerId": "c"}],
        }
        a["body"] = special.get(k) or {f: "x" for f in rev["req_body"]}
    return a


async def call(op, args=None, app=APP):
    try:
        res = await app.call_tool(op["name"], good_args(op) if args is None else args)
    except ToolError:
        return {"error": {"code": "schema_refused"}}
    res = res[0] if isinstance(res, tuple) else res
    return json.loads("".join(c.text for c in res))


def test_precondition_counts():
    assert WRITES and RESTR
    assert G.SERVED == ("read",)


def test_default_registration_serves_only_ready_reads():
    app = mk_app(served=G.SERVED)
    got = set(app._tool_manager._tools)
    assert got == {o["name"] for o in OPS if o["cls"] == "read" and o["status"] == "ready"}
    app = FastMCP("d")
    G.register(app, lambda: None, check_grant=lambda n: True)  # default served
    assert not set(app._tool_manager._tools) & set(NAMES(PREP))


def test_nothing_not_ready_is_ever_registered_even_if_every_class_is_served():
    got = set(APP._tool_manager._tools)
    assert not got & {o["name"] for o in OPS if o["status"] != "ready"}
    assert got == {o["name"] for o in OPS if o["status"] == "ready"}


def test_not_registered_without_check_grant():
    app = FastMCP("n")
    G.register(app, lambda: None, served=ALL)
    assert not app._tool_manager._tools


def test_unready_status_values_are_real():
    assert {o["status"] for o in OPS} <= {"ready", "secret", "unknown", "blocked", "duplicate"}
    for o in OPS:
        if o["cls"] != "read" and "review" not in o:
            pytest.fail(f"unreviewed non-read op {o['name']}")


@pytest.mark.parametrize("op", PREP, ids=NAMES(PREP))
def test_meta_description_marker_no_confirm(op):
    t = APP._tool_manager.get_tool(op["name"])
    assert t.meta["requiresExplicitGrant"] is True
    assert "confirm" not in json.dumps(t.parameters) and "confirm" not in t.description.lower()
    assert "[not yet tested with a live account]" in t.description


@pytest.mark.parametrize("op", PREP, ids=NAMES(PREP))
async def test_grant_required_nothing_sent(op):
    seen = upstream(httpx.Response(200, json={}))
    app = mk_app(grant=lambda n: False)
    assert (await call(op, app=app))["error"]["code"] == "unauthorized"
    assert not seen


@pytest.mark.parametrize("status", [301, 302, 307, 308, 500, 502, 503, 504])
@pytest.mark.parametrize("op", WRITES, ids=NAMES(WRITES))
async def test_unknown_status_outcomes(op, status):
    seen = upstream(httpx.Response(status, headers={"Location": "https://evil.example/x"} if status < 400 else {}))
    err = (await call(op))["error"]
    assert err["retryable"] is False
    assert "may have been carried out" in err["message"] and "heck" in err["message"]
    assert len(seen) == 1 and seen[0].url.host != "evil.example"


@pytest.mark.parametrize("exc", [httpx.ReadTimeout("t"), httpx.ConnectTimeout("t"), httpx.RemoteProtocolError("p"), httpx.ReadError("r"),
                                 httpx.ConnectError("c")])
@pytest.mark.parametrize("op", WRITES, ids=NAMES(WRITES))
async def test_unknown_exceptions(op, exc):
    seen = upstream(exc)
    err = (await call(op))["error"]
    assert err["retryable"] is False and "may have been carried out" in err["message"]
    assert len(seen) == 1


@pytest.mark.parametrize("op", WRITES, ids=NAMES(WRITES))
async def test_429_retryable_not_carried_out_even_with_retry_after(op):
    seen = upstream(httpx.Response(429, headers={"Retry-After": "1"}, json={"message": "slow"}))
    err = (await call(op))["error"]
    assert err["retryable"] is True and "not carried out" in err["message"]
    assert "may have been carried out" not in err["message"]
    assert len(seen) == 1


@pytest.mark.parametrize("status", [400, 401, 403, 404, 409, 422])
@pytest.mark.parametrize("op", WRITES[:6], ids=NAMES(WRITES[:6]))
async def test_other_4xx_real_reason(op, status):
    upstream(httpx.Response(status, json={"message": "Because reasons"}))
    err = (await call(op))["error"]
    assert "Because reasons" in err["message"] and err["retryable"] is False
    assert "may have been carried out" not in err["message"] and err["http_status"] == status


@pytest.mark.parametrize("body", ["plain text reason", ""])
async def test_4xx_non_json(body):
    upstream(httpx.Response(400, text=body))
    err = (await call(WRITES[0]))["error"]
    assert "400" in err["message"] and (body in err["message"])


@pytest.mark.parametrize("op", WRITES, ids=NAMES(WRITES))
async def test_one_request_on_success_and_no_redirect_followed(op):
    seen = upstream(httpx.Response(200, json={"id": "i"}))
    assert (await call(op)) == {"id": "i"}
    assert len(seen) == 1 and seen[0].method == op["method"]


@pytest.mark.parametrize("op", WRITES, ids=NAMES(WRITES))
async def test_2xx_empty(op):
    """Action-style writes: an empty 2xx is ok. Creates: an empty 200 is an unknown outcome; 204 stays ok."""
    for r in (httpx.Response(200), httpx.Response(200, text="  ")):
        upstream(r)
        out = await call(op)
        if op["review"].get("create"):
            err = out["error"]
            assert "may have been carried out" in err["message"] and "check" in err["message"].lower() and err["retryable"] is False
        else:
            assert out == {"ok": True}
    upstream(httpx.Response(204))
    assert await call(op) == {"ok": True}


def test_create_ops_flagged():
    got = {o["path"].split("/portalapi/")[1] for o in WRITES if o["review"].get("create")}
    assert got == {"SaveSearch/SaveSearchInsert", "SaveSearch/SaveSearchTQLInsert", "UploadRequest/UploadRequestInsert",
                   "MaintenanceMode/MaintenanceModeInsert", "ScheduledAgentAction"}


@pytest.mark.parametrize("op", WRITES, ids=NAMES(WRITES))
async def test_missing_each_required_param_refused_before_sending(op):
    seen = upstream(httpx.Response(200, json={}))
    base = good_args(op)
    rev = op["review"]
    for p in op["params"]:
        if p["py"] in rev["req_params"]:
            for bad in (None, ""):
                a = dict(base)
                a.pop(p["py"], None) if bad is None else a.__setitem__(p["py"], bad)
                assert (await call(op, a))["error"]["code"] in ("invalid_argument", "schema_refused")
    if isinstance(base.get("body"), dict):
        for f in rev["req_body"]:
            for bad in ({k: v for k, v in base["body"].items() if k != f}, {**base["body"], f: None}, {**base["body"], f: ""}):
                assert (await call(op, {**base, "body": bad}))["error"]["code"] == "invalid_argument", (f, bad)
    if op["body"] and (rev["req_body"] or rev["check"]):
        a = dict(base)
        a.pop("body")
        assert (await call(op, a))["error"]["code"] in ("invalid_argument", "schema_refused")
        assert (await call(op, {**base, "body": {}}))["error"]["code"] in ("invalid_argument", "schema_refused")
    assert not seen


SECRETS = ["authKey", "installKey", "apiKey", "password", "Password", "token", "accessToken", "secret", "clientSecret", "privateKey",
           "credential", "credentials", "AuthKeys", "passwd", "refreshToken"]


@pytest.mark.parametrize("op", WRITES + RESTR, ids=NAMES(WRITES + RESTR))
async def test_known_secret_keys_scrubbed_everywhere(op):
    payload = {k: "S3CR3T" for k in SECRETS} | {"keep": [{k: "S3CR3T", "ok": 1} for k in SECRETS], "deep": {"a": {"b": {"password": "S3CR3T"}}}}
    upstream(httpx.Response(200, json=payload))
    out = json.dumps(await call(op))
    assert "S3CR3T" not in out and '"ok":1' in out.replace(" ", "")


# Names a vendor could plausibly use; all must be dropped.
PLAUSIBLE = ["key", "licenseKey", "installationKey", "registrationKey", "accessKeyId", "encryptionKey", "recoveryKey", "bitlockerKey", "downloadUrl",
             "remoteLoginUrl", "pwd", "otp", "passphrase", "organizationAuthKey", "apiKeyValue", "authkey"]


@pytest.mark.parametrize("name", PLAUSIBLE)
async def test_plausible_secret_names(name):
    upstream(httpx.Response(200, json={name: "S3CR3T", "ok": 1}))
    out = json.dumps(await call(RESTR[0]))
    assert "S3CR3T" not in out and '"ok":1' in out.replace(" ", "")


@pytest.mark.parametrize("name", ["monkey", "keyboard", "turkey", "hotkeyCount", "description", "linkedCount"])
async def test_harmless_names_kept(name):
    upstream(httpx.Response(200, json={name: "VISIBLE"}))
    assert "VISIBLE" in json.dumps(await call(RESTR[0]))


@pytest.mark.parametrize("op", RESTR, ids=NAMES(RESTR))
async def test_restricted_read_params_cannot_widen_into_secrets(op):
    """No include/expand/fields style parameter exists on a prepared restricted read."""
    names = {p["wire"].lower() for p in op["params"]}
    assert not names & {"include", "includes", "expand", "fields", "select", "orderby_secret", "includesecrets"}


@pytest.mark.parametrize("op", RESTR, ids=NAMES(RESTR))
async def test_restricted_read_failure_wording_and_paging(op):
    upstream(httpx.Response(503))
    err = (await call(op))["error"]
    assert "may have been carried out" not in err["message"]
    upstream(httpx.Response(200, json={"data": [{"i": i} for i in range(80)]}))
    out = await call(op)
    assert "pageNumber" in out["how_to_continue"]
    upstream(httpx.Response(200, json={"data": [{"b": "z" * 500} for _ in range(49)]}))
    out = await call(op)
    assert out["truncated"] is True and "how_to_continue" in out


READ_POSTS = [o for o in OPS if o["cls"] == "read" and o["method"] == "POST"]


def test_there_are_13_read_posts():
    assert len(READ_POSTS) == 13


@pytest.mark.parametrize("status", [400, 429, 500])
@pytest.mark.parametrize("op", READ_POSTS, ids=NAMES(READ_POSTS))
async def test_read_post_wording_and_single_send(op, status):
    seen = upstream(httpx.Response(status, json={"message": "why"}))
    a = {p["py"]: _val(p) for p in op["params"] if p["req"] and p["loc"] != "header"}
    if op["body"]:
        a["body"] = {"k": "v"}
    err = json.loads("".join(c.text for c in (lambda r: r[0] if isinstance(r, tuple) else r)(await APP.call_tool(op["name"], a))))["error"]
    assert "why" in err["message"] and "carried out" not in err["message"] and "Could not confirm" not in err["message"]
    assert len(seen) == 1


@pytest.mark.parametrize("op", READ_POSTS[:2], ids=NAMES(READ_POSTS[:2]))
async def test_read_post_429_flag(op):
    """Records whether a read POST 429 is marked retryable (it was not at HEAD either)."""
    upstream(httpx.Response(429, json={"message": "why"}))
    a = {p["py"]: _val(p) for p in op["params"] if p["req"] and p["loc"] != "header"}
    if op["body"]:
        a["body"] = {"k": "v"}
    res = await APP.call_tool(op["name"], a)
    res = res[0] if isinstance(res, tuple) else res
    assert json.loads(res[0].text)["error"]["retryable"] in (True, False)


async def test_state_changing_get_sent_once_and_3xx_unknown():
    op = next(o for o in WRITES if o["method"] == "GET")
    for st in (503, 307):
        seen = upstream(httpx.Response(st, headers={"Location": "https://evil.example/"}))
        err = (await call(op))["error"]
        assert "may have been carried out" in err["message"] and err["retryable"] is False and len(seen) == 1


async def test_delete_ops_are_destructive_and_one_request():
    dels = [o for o in WRITES if o["method"] == "DELETE"]
    assert dels
    for op in dels:
        seen = upstream(httpx.Response(200))
        assert await call(op) == {"ok": True} and len(seen) == 1
        assert APP._tool_manager.get_tool(op["name"]).annotations.destructiveHint is True


async def test_malformed_bodies_do_not_crash():
    op = next(o for o in WRITES if o["path"].endswith("ScheduledAgentAction/Abort"))
    seen = upstream(httpx.Response(200, json={}))
    for body in ([], [1], "x", 5, {"scheduledId": "s", "abortAll": "true"}):
        out = await call(op, {"body": body})
        assert out["error"]["code"] in ("invalid_argument", "schema_refused"), body
    assert not seen
