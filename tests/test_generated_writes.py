"""Generated write, delete and restricted-read tools, prepared but not registered (generated.SERVED).

Every tool is called against a fake upstream (httpx.MockTransport) and checked against the rules all tools follow:
off unless granted, one request per write, no redirects, honest failure wording, secrets never returned,
paging that can be continued, and the not-tested marker.
"""
import json

import httpx
import pytest
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError

from threatlocker_mcp.api_client import ThreatLockerClient, ThreatLockerCredentials
from threatlocker_mcp.tools import generated as G
from threatlocker_mcp.tools import generated_writes as W
from threatlocker_mcp.tools.generated_ops import OPS

CLASSES = ("read", "restricted_read", "write", "high_risk")
READY = [o for o in OPS if o["status"] == "ready" and "review" in o]
WRITES = [o for o in READY if o["cls"] in ("write", "high_risk")]
RESTRICTED = [o for o in READY if o["cls"] == "restricted_read"]
ALL_ACTIVE = {o["name"] for o in READY}
ids = lambda ops: [o["name"].split("portalapi_", 1)[-1] for o in ops]  # noqa: E731

SAMPLE_BODY = {
    "ScheduledAgentAction": {"scheduledType": 1, "scheduledTypePayload": "v", "appliesTo": [{"id": "c"}], "batchAmount": 25,
                             "startDate": "2027-01-01", "windowStartTime": "01:00", "windowEndTime": "05:00"},
    "ScheduledAgentAction/Abort": {"scheduledId": "s", "abortAll": True},
    "ScheduledAgentAction/Update": {"scheduledId": "s", "applyAll": True},
    "Computer/ComputerUpdateShouldRestartByIds": [{"computerId": "c", "organizationId": "o", "computerName": "n"}],
}


def key(op):
    return op["path"][len("/portalapi/"):]


def body_for(op):
    if key(op) in SAMPLE_BODY:
        return SAMPLE_BODY[key(op)]
    return {k: "x" for k in op["review"]["req_body"]} | {"extra": 1}


def args_for(op):
    a = {p["py"]: "7" if p["type"] == "string" else 7 for p in op["params"] if p["req"] and p["loc"] != "header"}
    if op["body"]:
        a["body"] = body_for(op)
    return a


class Upstream:
    def __init__(self, reply):
        self.reply, self.requests = reply, []

    def handler(self, request):
        self.requests.append(request)
        if request.url.host == "example.com":
            return httpx.Response(200, json={"followed": True})
        return self.reply(request) if callable(self.reply) else self.reply

    def client(self):
        http = httpx.AsyncClient(transport=httpx.MockTransport(self.handler))
        return ThreatLockerClient(ThreatLockerCredentials("k", None, "g"), http)


STATE = {"up": Upstream(httpx.Response(200, json={})), "grant": lambda n: True}
APP = FastMCP("t")
G.register(APP, lambda: STATE["up"].client(), check_grant=lambda n: STATE["grant"](n), served=CLASSES)


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch):
    import asyncio

    async def fast(*a, **k):
        return None

    monkeypatch.setattr(asyncio, "sleep", fast)
    STATE["grant"] = lambda n: True


def use(reply):
    STATE["up"] = Upstream(reply)
    return STATE["up"]


async def call(op, args=None):
    try:
        res = await APP.call_tool(op["name"], args if args is not None else args_for(op))
    except ToolError:  # the schema itself refuses (a required argument is absent): nothing was sent
        return {"error": {"code": "invalid_argument"}}
    content = res[0] if isinstance(res, tuple) else res
    return json.loads("".join(c.text for c in content))


def _raise(exc):
    def reply(request):
        raise exc

    return reply


UNKNOWN = {
    "503": httpx.Response(503),
    "500_body": httpx.Response(500, json={"message": "boom"}),
    "timeout": _raise(httpx.ReadTimeout("slow")),
    "disconnect": _raise(httpx.RemoteProtocolError("closed")),
    "redirect": httpx.Response(307, headers={"Location": "https://example.com/elsewhere"}),
}


def test_the_review_covers_every_operation_and_serves_nothing_new():
    assert G.SERVED == ("read",)
    assert {o["status"] for o in OPS} <= {"ready", "secret", "unknown", "blocked", "duplicate"}
    assert not [o["name"] for o in OPS if o["cls"] != "read" and o["status"] == "unreviewed"]
    assert len(WRITES) == 27 and len(RESTRICTED) == 8


def test_only_reads_are_registered_by_default():
    app = FastMCP("t")
    G.register(app, lambda: None, check_grant=lambda n: True)
    names = set(app._tool_manager._tools)
    assert names and not names & ALL_ACTIVE
    assert all(next(o for o in OPS if o["name"] == n)["cls"] == "read" for n in names)


def test_secret_unknown_blocked_and_duplicate_operations_are_never_registered():
    held = {o["name"] for o in OPS if o["status"] in ("secret", "unknown", "blocked", "duplicate")}
    assert held and not held & set(APP._tool_manager._tools)


@pytest.mark.parametrize("op", READY, ids=ids(READY))
async def test_tool_is_gated_described_and_has_no_confirm(op):
    tool = APP._tool_manager.get_tool(op["name"])
    assert tool.meta["requiresExplicitGrant"] is True
    assert "confirm" not in tool.parameters["properties"]
    assert W.NOT_TESTED in tool.description
    assert op["review"]["desc"] in tool.description
    assert (tool.annotations.readOnlyHint is True) == (op["cls"] == "restricted_read")
    required = set(tool.parameters.get("required", []))
    assert {p["py"] for p in op["params"] if p["py"] in op["review"]["req_params"]} <= required


@pytest.mark.parametrize("op", READY, ids=ids(READY))
async def test_refused_without_the_grant_and_nothing_is_sent(op):
    up = use(httpx.Response(200, json={}))
    STATE["grant"] = lambda n: False
    assert (await call(op))["error"]["code"] == "unauthorized"
    STATE["grant"] = lambda n: n != op["name"]
    assert (await call(op))["error"]["code"] == "unauthorized"
    assert up.requests == []


@pytest.mark.parametrize("op", WRITES, ids=ids(WRITES))
async def test_a_write_goes_out_once_with_the_right_method_path_and_body(op):
    up = use(httpx.Response(200, json={"id": "new"}))
    out = await call(op)
    assert out == {"id": "new"}
    (req,) = up.requests
    assert req.method == op["method"]
    assert req.url.path == "/portalapi/" + key(op).replace("{applicationId}", "7")
    if op["body"]:
        assert json.loads(req.content) == body_for(op)
    for p in op["params"]:
        if p["loc"] == "query" and p["req"]:
            assert req.url.params[p["wire"]] == "7"


@pytest.mark.parametrize("op", WRITES, ids=ids(WRITES))
async def test_a_write_with_an_empty_answer_is_ok(op):
    use(httpx.Response(204 if op["review"].get("create") else 200))
    assert await call(op) == {"ok": True}


@pytest.mark.parametrize("case", list(UNKNOWN))
@pytest.mark.parametrize("op", WRITES, ids=ids(WRITES))
async def test_unknown_outcome_says_it_may_have_run(op, case):
    up = use(UNKNOWN[case])
    err = (await call(op))["error"]
    assert "may have been carried out already" in err["message"]
    assert "check" in err["message"].lower()
    assert err["retryable"] is False
    assert len(up.requests) == 1  # not retried, not redirected
    assert not any(r.url.host == "example.com" for r in up.requests)


@pytest.mark.parametrize("op", WRITES, ids=ids(WRITES))
async def test_429_says_not_carried_out_and_may_be_sent_again(op):
    up = use(httpx.Response(429, json={"message": "slow down"}))
    err = (await call(op))["error"]
    assert err["code"] == "rate_limited" and err["retryable"] is True
    assert "not carried out" in err["message"] and "send again" in err["message"]
    assert len(up.requests) == 1


@pytest.mark.parametrize("op", WRITES, ids=ids(WRITES))
async def test_other_4xx_gives_the_vendor_reason(op):
    up = use(httpx.Response(400, json={"message": "Name already in use"}))
    err = (await call(op))["error"]
    assert err["code"] == "invalid_argument" and err["http_status"] == 400
    assert "Name already in use" in err["message"]
    assert "may have been carried out" not in err["message"] and err["retryable"] is False
    assert len(up.requests) == 1


@pytest.mark.parametrize("op", WRITES, ids=ids(WRITES))
async def test_missing_required_input_sends_nothing(op):
    up = use(httpx.Response(200, json={}))
    rev = op["review"]
    cases = []
    for p in op["params"]:
        if p["py"] in rev["req_params"]:
            cases.append({k: v for k, v in args_for(op).items() if k != p["py"]})
    if rev["req_body"] and isinstance(body_for(op), dict):
        for k in rev["req_body"]:
            cases.append({**args_for(op), "body": {a: b for a, b in body_for(op).items() if a != k}})
    if op["body"] and (rev["req_body"] or rev["check"]):
        cases.append({k: v for k, v in args_for(op).items() if k != "body"})
    for a in cases:
        out = await call(op, a)
        assert out["error"]["code"] == "invalid_argument", a
    assert up.requests == []


@pytest.mark.parametrize("op", WRITES, ids=ids(WRITES))
async def test_a_header_only_call_cannot_pass_the_required_checks(op):
    """Optional headers (organization ids) never stand in for a required field."""
    up = use(httpx.Response(200, json={}))
    a = {p["py"]: "7" for p in op["params"] if p["loc"] == "header"}
    if op["review"]["req_body"] or op["review"]["req_params"]:
        out = await call(op, a)
        assert out["error"]["code"] == "invalid_argument"
        assert up.requests == []


@pytest.mark.parametrize("op", WRITES, ids=ids(WRITES))
async def test_a_response_never_carries_a_key_or_password(op):
    use(httpx.Response(200, json={"id": 1, "authKey": "a", "installKey": "i", "nested": [{"password": "p", "apiToken": "t", "name": "n"}]}))
    out = await call(op)
    assert out == {"id": 1, "nested": [{"name": "n"}]}


def test_deletes_say_they_cannot_be_undone():
    deletes = [o for o in WRITES if o["method"] == "DELETE"]
    assert len(deletes) == 2
    for o in deletes:
        assert "Permanent" in o["review"]["desc"] and "no restore" in o["review"]["desc"]
        tool = APP._tool_manager.get_tool(o["name"])
        assert tool.annotations.destructiveHint is True and tool.annotations.idempotentHint is True


@pytest.mark.parametrize("op", RESTRICTED, ids=ids(RESTRICTED))
async def test_a_restricted_read_is_a_read_with_a_vendor_reason_on_failure(op):
    up = use(httpx.Response(400, json={"message": "Bad filter"}))
    err = (await call(op))["error"]
    assert "Bad filter" in err["message"] and "change" not in err["message"].lower()
    assert "may have been carried out" not in err["message"]
    assert len(up.requests) == 1


@pytest.mark.parametrize("op", RESTRICTED, ids=ids(RESTRICTED))
async def test_a_restricted_read_429_is_not_a_write_message(op):
    use(httpx.Response(429, json={"message": "slow"}))
    err = (await call(op))["error"]
    assert err["code"] == "rate_limited" and "not carried out" not in err["message"]


@pytest.mark.parametrize("op", RESTRICTED, ids=ids(RESTRICTED))
async def test_a_cut_restricted_read_says_how_to_continue(op):
    rows = [{"id": i, "email": f"u{i}@example.com"} for i in range(120)]
    use(httpx.Response(200, json={"data": rows}))
    out = await call(op)
    assert out["data"][-1]["_truncated"]
    assert out["how_to_continue"] == W.PAGED_HINT
    use(httpx.Response(200, json={"data": [{"blob": "z" * 500} for _ in range(48)]}))
    out = await call(op)
    assert out["truncated"] is True and "pageNumber" in out["how_to_continue"]


@pytest.mark.parametrize("op", RESTRICTED, ids=ids(RESTRICTED))
async def test_a_restricted_read_never_returns_a_key(op):
    use(httpx.Response(200, json={"rows": [{"ip": "1.2.3.4", "secretKey": "s"}]}))
    assert await call(op) == {"rows": [{"ip": "1.2.3.4"}]}


@pytest.mark.parametrize("body,ok", [
    ({"scheduledId": "s", "abortAll": True}, True),
    ({"scheduledId": "s", "abortAll": True, "appliesTo": [{"id": 1}]}, False),
    ({"scheduledId": "s", "abortAll": False}, False),
    ({"scheduledId": "s", "abortAll": False, "appliesTo": [{"id": 1}]}, True),
    ({"scheduledId": "s"}, False),
])
async def test_abort_follows_the_vendor_rule(body, ok):
    op = next(o for o in WRITES if key(o) == "ScheduledAgentAction/Abort")
    up = use(httpx.Response(200, json={}))
    out = await call(op, {"body": body})
    assert ("error" not in out) is ok and len(up.requests) == int(ok)


async def test_schedule_checks_batch_size_and_payload():
    op = next(o for o in WRITES if key(o) == "ScheduledAgentAction")
    up = use(httpx.Response(200, json={}))
    for bad in ({"batchAmount": 30}, {"scheduledTypePayload": ""}):
        out = await call(op, {"body": SAMPLE_BODY["ScheduledAgentAction"] | bad})
        assert out["error"]["code"] == "invalid_argument"
    assert up.requests == []


async def test_a_get_that_changes_data_is_sent_once_and_never_retried():
    op = next(o for o in WRITES if o["method"] == "GET")
    up = use(httpx.Response(503))
    err = (await call(op))["error"]
    assert "may have been carried out already" in err["message"] and len(up.requests) == 1


def test_read_posts_are_not_called_writes():
    """The 13 read POSTs that are served keep plain failure wording."""
    posts = [o for o in OPS if o["cls"] == "read" and o["method"] == "POST"]
    assert len(posts) == 13


@pytest.mark.parametrize("case", ["400", "429", "503"])
@pytest.mark.parametrize("op", [o for o in OPS if o["cls"] == "read" and o["method"] == "POST"], ids=lambda o: o["name"][-30:])
async def test_a_served_read_post_gives_the_vendor_reason(op, case):
    up = use(httpx.Response(int(case), json={"message": "the reason"}))
    args = {p["py"]: "7" if p["type"] == "string" else 7 for p in op["params"] if p["req"] and p["loc"] != "header"}
    if op["body"]:
        args["body"] = {"k": "v"}
    err = (await call(op, args))["error"]
    assert "the reason" in err["message"]
    assert "may have been carried out" not in err["message"] and "not carried out" not in err["message"]
    assert "Could not confirm" not in err["message"]
    assert len(up.requests) == 1
