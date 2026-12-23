"""Generated tools beyond plain reads: restricted reads, writes, deletes and the four tools that return a secret.

Every tool is called against a fake upstream (httpx.MockTransport) and checked against the rules all tools follow:
off unless granted, one request per change, no redirects, honest failure wording, secrets scrubbed everywhere except
in the four reveal tools, paging that can be continued, and the not-tested marker.
"""
import json
import logging
import re

import httpx
import pytest
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError

from threatlocker_mcp.api_client import ThreatLockerClient, ThreatLockerCredentials
from threatlocker_mcp.tools import generated as G
from threatlocker_mcp.tools import generated_notes as N
from threatlocker_mcp.tools import generated_writes as W
from threatlocker_mcp.tools.generated_ops import OPS

CLASSES = ("read", "restricted_read", "write", "high_risk")
REGISTERED = [o for o in OPS if o["name"] not in G.EXCLUDED and o["cls"] in G.SERVED]
READY = [o for o in REGISTERED if "review" in o]  # everything that is not a plain read
READS = [o for o in REGISTERED if o["cls"] == "read"]
WRITES = [o for o in READY if o["cls"] in G.CHANGING]
RESTRICTED = [o for o in READY if o["cls"] == "restricted_read"]
REVEAL = [o for o in READY if o["name"] in N._REVEAL_NAMES]
NO_REVEAL = [o for o in REGISTERED if o["name"] not in N._REVEAL_NAMES]
CREATES = [o for o in WRITES if o["review"]["create"]]
BOOLS = [o for o in WRITES if o.get("bool_body")]
ids = lambda ops: [o["name"].split("portalapi_", 1)[-1] for o in ops]  # noqa: E731

SAMPLE_BODY = {
    "ScheduledAgentAction": {"scheduledType": 1, "scheduledTypePayload": "v", "appliesTo": [{"id": "c"}], "batchAmount": 25,
                             "startDate": "2027-01-01", "windowStartTime": "01:00", "windowEndTime": "05:00"},
    "ScheduledAgentAction/Abort": {"scheduledId": "s", "abortAll": True},
    "ScheduledAgentAction/Update": {"scheduledId": "s", "applyAll": True},
    "Computer/ComputerUpdateShouldRestartByIds": [{"computerId": "c", "organizationId": "o", "computerName": "n"}],
}
UNKNOWN_WORDS = re.compile(r"may (already )?have been carried out( already)?")


def key(op):
    return op["path"][len("/portalapi/"):]


def body_for(op):
    if key(op) in SAMPLE_BODY:
        return SAMPLE_BODY[key(op)]
    return {k: "x" for k in op["review"]["req_body"]} | {"extra": 1}


def args_for(op):
    a = {}
    for p in op["params"]:
        if p["req"] and p["loc"] != "header":
            a[p["py"]] = True if p["type"] == "boolean" else "7" if p["type"] == "string" else 7
    if op["body"]:
        a["body"] = body_for(op) if "review" in op else ({"k": "v"} if op["body"]["kind"] != "text" else "<x/>")
    return a


class Upstream:
    def __init__(self, reply):
        self.reply, self.requests = reply, []

    def handler(self, request):
        self.requests.append(request)
        if request.url.host == "example.com":
            return httpx.Response(200, json={"followed": True})
        if callable(self.reply):
            return self.reply(request)
        return self.reply

    def client(self):
        http = httpx.AsyncClient(transport=httpx.MockTransport(self.handler))
        return ThreatLockerClient(ThreatLockerCredentials("api-key-123", None, "g"), http)


STATE = {"up": Upstream(httpx.Response(200, json={})), "grant": lambda n: True}
APP = FastMCP("t")
G.register(APP, lambda: STATE["up"].client(), check_grant=lambda n: STATE["grant"](n), guard=N.guard, shape=N.shape)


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


async def raw(op, args=None):
    try:
        res = await APP.call_tool(op["name"], args if args is not None else args_for(op))
    except ToolError:  # the schema itself refuses (a required argument is absent): nothing was sent
        return json.dumps({"error": {"code": "invalid_argument"}})
    content = res[0] if isinstance(res, tuple) else res
    return "".join(c.text for c in content)


async def call(op, args=None):
    return json.loads(await raw(op, args))


def _raise(exc):
    def reply(request):
        raise exc

    return reply


MOVED = {"Location": "https://example.com/elsewhere"}
UNKNOWN = {
    "500": httpx.Response(500, json={"message": "boom"}),
    "502": httpx.Response(502),
    "503": httpx.Response(503),
    "301": httpx.Response(301, headers=MOVED),
    "307": httpx.Response(307, headers=MOVED),
    "308": httpx.Response(308, headers=MOVED),
    "timeout": _raise(httpx.ReadTimeout("slow")),
    "connect_timeout": _raise(httpx.ConnectTimeout("slow")),
    "disconnect": _raise(httpx.RemoteProtocolError("closed")),
}


# ---- registry, gating, description, annotations

def test_every_class_is_registered_and_the_excluded_are_not():
    assert G.SERVED == CLASSES and G.NEVER_SERVED == frozenset()
    names = set(APP._tool_manager._tools)
    assert names == {o["name"] for o in REGISTERED}
    assert {o["cls"] for o in REGISTERED} == set(CLASSES)
    held = {o["name"] for o in OPS if o["status"] != "ready"}
    assert held and held == set(G.EXCLUDED) and not held & names
    assert not [o["name"] for o in OPS if o["cls"] != "read" and o["status"] == "unreviewed"]
    assert len(WRITES) == 30 and len(RESTRICTED) == 18 and len(REVEAL) == 8 and len(READS) == 39


def test_nothing_is_registered_without_the_grant_gate():
    app = FastMCP("t")
    G.register(app, lambda: None, guard=N.guard, shape=N.shape)
    assert not app._tool_manager._tools


def test_reviewed_tools_are_not_registered_without_their_guard():
    app = FastMCP("t")
    G.register(app, lambda: None, check_grant=lambda n: True)
    names = set(app._tool_manager._tools)
    assert names == {o["name"] for o in READS} and not names & {o["name"] for o in READY}


@pytest.mark.parametrize("op", REGISTERED, ids=ids(REGISTERED))
def test_tool_is_gated_described_and_has_no_confirm(op):
    tool = APP._tool_manager.get_tool(op["name"])
    assert tool.meta["requiresExplicitGrant"] is True
    assert "confirm" not in tool.parameters["properties"]
    assert W.NOT_TESTED in tool.description
    assert tool.description.startswith(op["summary"])
    if "review" in op:
        assert op["review"]["desc"] in tool.description
        required = set(tool.parameters.get("required", []))
        assert {p["py"] for p in op["params"] if p["py"] in op["review"]["req_params"]} <= required


@pytest.mark.parametrize("op", REGISTERED, ids=ids(REGISTERED))
def test_annotations(op):
    a = APP._tool_manager.get_tool(op["name"]).annotations
    if op["cls"] in ("read", "restricted_read"):
        assert a.readOnlyHint is True and a.destructiveHint is False
    else:
        assert a.readOnlyHint is False
        if op["method"] == "DELETE" or op["cls"] == "high_risk":
            assert a.destructiveHint is True
    if op["method"] == "DELETE":
        assert a.idempotentHint is True


@pytest.mark.parametrize("op", READY, ids=ids(READY))
async def test_refused_without_the_grant_and_nothing_is_sent(op):
    up = use(httpx.Response(200, json={}))
    STATE["grant"] = lambda n: False
    assert (await call(op))["error"]["code"] == "unauthorized"
    STATE["grant"] = lambda n: n != op["name"]  # the grant of another tool does not help
    assert (await call(op))["error"]["code"] == "unauthorized"
    assert up.requests == []


# ---- a change goes out once

@pytest.mark.parametrize("op", WRITES, ids=ids(WRITES))
async def test_a_write_goes_out_once_with_the_right_method_path_and_body(op):
    up = use(httpx.Response(200, json={"id": "new"}))
    out = await call(op)
    assert out == {"id": "new"}
    (req,) = up.requests
    assert req.method == op["method"]
    assert req.url.path == "/portalapi/" + key(op).replace("{applicationId}", "7")
    assert req.headers["authorization"] == "api-key-123"
    if op.get("bool_body"):
        assert json.loads(req.content) is True
    elif op["body"]:
        assert json.loads(req.content) == body_for(op)
    else:
        assert not req.content
    for p in op["params"]:
        if p["loc"] == "query" and p["req"]:
            assert req.url.params[p["wire"]] == "7"


@pytest.mark.parametrize("value", [True, False])
@pytest.mark.parametrize("op", BOOLS, ids=ids(BOOLS))
async def test_a_bool_body_tool_sends_the_bare_value(op, value):
    assert {key(o) for o in BOOLS} == W.BOOL_BODY
    up = use(httpx.Response(200, json={"ok": 1}))
    await call(op, {"value": value})
    (req,) = up.requests
    assert req.content in (b"true", b"false") and json.loads(req.content) is value
    assert "value" not in req.url.params


@pytest.mark.parametrize("op", BOOLS, ids=ids(BOOLS))
async def test_a_bool_body_tool_needs_its_value(op):
    up = use(httpx.Response(200, json={}))
    assert (await call(op, {}))["error"]["code"] == "invalid_argument"
    assert up.requests == []


@pytest.mark.parametrize("op", WRITES, ids=ids(WRITES))
async def test_a_write_is_never_retried_or_redirected(op):
    for reply in (httpx.Response(307, headers=MOVED), httpx.Response(503), _raise(httpx.ReadTimeout("t"))):
        up = use(reply)
        assert "error" in await call(op)
        assert len(up.requests) == 1
        assert not any(r.url.host == "example.com" for r in up.requests)


@pytest.mark.parametrize("op", [o for o in WRITES if not o["review"]["create"]], ids=ids([o for o in WRITES if not o["review"]["create"]]))
async def test_a_change_with_a_204_is_ok_and_an_empty_200_is_unknown(op):
    use(httpx.Response(204))
    assert await call(op) == {"ok": True}
    for raw_body in (b"", b"  \n", b"null"):
        up = use(httpx.Response(200, content=raw_body))
        err = (await call(op))["error"]
        assert err["retryable"] is False and UNKNOWN_WORDS.search(err["message"]), err
        assert len(up.requests) == 1


@pytest.mark.parametrize("raw_body", [b"", b"  \n", b"null"])
@pytest.mark.parametrize("status", [200, 201, 202])
@pytest.mark.parametrize("op", CREATES, ids=ids(CREATES))
async def test_a_create_with_an_empty_answer_is_unknown(op, status, raw_body):
    up = use(httpx.Response(status, content=raw_body))
    err = (await call(op))["error"]
    assert err["retryable"] is False and UNKNOWN_WORDS.search(err["message"])
    assert len(up.requests) == 1


@pytest.mark.parametrize("op", CREATES, ids=ids(CREATES))
async def test_a_create_with_a_204_or_a_record_is_ok(op):
    use(httpx.Response(204))
    assert "error" not in await call(op)
    use(httpx.Response(200, json={"id": "new"}))
    assert "new" in await raw(op)


def test_the_creates_are_the_known_six():
    assert sorted(key(o) for o in CREATES) == sorted([
        "MaintenanceMode/MaintenanceModeInsert", "SaveSearch/SaveSearchInsert", "SaveSearch/SaveSearchTQLInsert",
        "ScheduledAgentAction", "UploadRequest/UploadRequestInsert", "Organization/OrganizationUpdateAuthKeyById"])


@pytest.mark.parametrize("case", list(UNKNOWN))
@pytest.mark.parametrize("op", WRITES, ids=ids(WRITES))
async def test_unknown_outcome_says_it_may_have_run(op, case):
    up = use(UNKNOWN[case])
    err = (await call(op))["error"]
    assert UNKNOWN_WORDS.search(err["message"]), err
    assert "check" in err["message"].lower()
    assert err["retryable"] is False
    assert len(up.requests) == 1  # not retried, not redirected
    assert not any(r.url.host == "example.com" for r in up.requests)


@pytest.mark.parametrize("op", WRITES, ids=ids(WRITES))
async def test_429_says_not_carried_out_and_may_be_sent_again(op):
    up = use(httpx.Response(429, json={"message": "slow down"}))
    err = (await call(op))["error"]
    assert err["code"] == "rate_limited" and err["retryable"] is True and err["http_status"] == 429
    assert "not carried out" in err["message"] and "again" in err["message"]
    assert not UNKNOWN_WORDS.search(err["message"])
    assert len(up.requests) == 1


@pytest.mark.parametrize("status", [400, 403, 404, 409, 422])
@pytest.mark.parametrize("op", WRITES, ids=ids(WRITES))
async def test_other_4xx_gives_the_vendor_reason(op, status):
    up = use(httpx.Response(status, json={"message": "Name already in use"}))
    err = (await call(op))["error"]
    assert err["http_status"] == status and err["retryable"] is False
    assert "Name already in use" in err["message"]
    assert not UNKNOWN_WORDS.search(err["message"]) and "not carried out" not in err["message"]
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
        cases.append({**args_for(op), "body": "" if rev["req_body"] else None})
    for a in cases:
        assert (await call(op, a))["error"]["code"] == "invalid_argument", a
    assert up.requests == []


@pytest.mark.parametrize("op", WRITES, ids=ids(WRITES))
async def test_a_header_only_call_cannot_pass_the_required_checks(op):
    """Optional headers (organization ids) never stand in for a required field."""
    up = use(httpx.Response(200, json={}))
    a = {p["py"]: "7" for p in op["params"] if p["loc"] == "header"}
    if op["review"]["req_body"] or op["review"]["req_params"] or op["body"] or op.get("bool_body"):
        assert (await call(op, a))["error"]["code"] == "invalid_argument"
        assert up.requests == []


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
    for reply in (httpx.Response(503), httpx.Response(429)):
        up = use(reply)
        err = (await call(op))["error"]
        assert len(up.requests) == 1 and err["http_status"] == reply.status_code
        assert bool(UNKNOWN_WORDS.search(err["message"])) is (reply.status_code == 503)


# ---- deletes

DELETES = [o for o in WRITES if o["method"] == "DELETE"]


def test_deletes_say_they_cannot_be_undone():
    assert len(DELETES) == 2
    for o in DELETES:
        assert "Permanent" in o["review"]["desc"] and "no restore" in o["review"]["desc"]
        tool = APP._tool_manager.get_tool(o["name"])
        assert tool.annotations.destructiveHint is True and tool.annotations.idempotentHint is True
        assert tool.annotations.readOnlyHint is False


@pytest.mark.parametrize("case", ["ok", "500", "timeout", "307", "429"])
@pytest.mark.parametrize("op", DELETES, ids=ids(DELETES))
async def test_a_delete_is_one_request(op, case):
    reply = {"ok": httpx.Response(200, json={"deleted": 1}), "429": httpx.Response(429)}.get(case) or UNKNOWN[case]
    up = use(reply)
    await call(op)
    (req,) = up.requests
    assert req.method == "DELETE" and req.url.params["saveSearchId"] == "7"


# ---- restricted reads and plain reads

@pytest.mark.parametrize("op", RESTRICTED, ids=ids(RESTRICTED))
async def test_a_restricted_read_gives_the_vendor_reason_on_a_4xx(op):
    up = use(httpx.Response(400, json={"message": "Bad filter"}))
    err = (await call(op))["error"]
    assert "Bad filter" in err["message"] and not UNKNOWN_WORDS.search(err["message"])
    assert len(up.requests) == 1


@pytest.mark.parametrize("op", RESTRICTED, ids=ids(RESTRICTED))
async def test_a_restricted_read_says_what_it_returns(op):
    desc = op["review"]["desc"]
    assert desc and desc in APP._tool_manager.get_tool(op["name"]).description


@pytest.mark.parametrize("op", [o for o in RESTRICTED if o["name"] not in N._REVEAL_NAMES], ids=ids([o for o in RESTRICTED if o["name"] not in N._REVEAL_NAMES]))
async def test_a_cut_restricted_read_says_how_to_continue(op):
    rows = [{"id": i, "email": f"u{i}@example.com"} for i in range(120)]
    use(httpx.Response(200, json={"data": rows}))
    out = await call(op)
    assert "_truncated" in out["data"][-1] and "more items omitted" in out["data"][-1]["_truncated"]
    names = {p["py"] for p in op["params"]}
    assert ("page_number" in out["data"][-1]["_truncated"]) == ({"page_size", "page_number"} <= names)
    use(httpx.Response(200, json={"data": [{"blob": "z" * 500} for _ in range(48)]}))
    out = await call(op)
    assert out["truncated"] is True and "note" in out and ("page_number" in out["note"]) == ({"page_size", "page_number"} <= names)


async def test_a_cut_read_with_paging_parameters_names_them():
    op = next(o for o in READS if {"page_size", "page_number"} <= {p["py"] for p in o["params"]})
    use(httpx.Response(200, json={"data": [{"id": i} for i in range(80)]}))
    assert "page_number" in json.dumps(await call(op, args_for(op)))


@pytest.mark.parametrize("case", ["400", "429", "503"])
@pytest.mark.parametrize("op", [o for o in READS if o["method"] == "POST"], ids=ids([o for o in READS if o["method"] == "POST"]))
async def test_a_read_post_gives_the_vendor_reason(op, case):
    up = use(httpx.Response(int(case), json={"message": "the reason"}))
    err = (await call(op, args_for(op)))["error"]
    assert "the reason" in err["message"]
    assert len(up.requests) == 1


# ---- secrets

SECRETS = {"id": 1, "authKey": "S-auth", "installKey": "S-install", "nested": [{"password": "S-pw", "apiToken": "S-tok", "name": "keep"}],
           "downloadUrl": "https://dl.example/S-url", "licenseKey": "S-lic", "pairs": [{"name": "installKey", "value": "S-pair"}]}
LINKS = {"webhookUrl": "https://hook.example/S-link", "links": ["S-link2"]}


@pytest.mark.parametrize("op", NO_REVEAL, ids=ids(NO_REVEAL))
async def test_secrets_are_scrubbed_from_every_tool_except_the_reveal_ones(op):
    use(httpx.Response(200, json={**SECRETS, "nested2": {"clientSecret": "S-cs", "ok": 1}}))
    out = await raw(op, args_for(op))
    assert "S-" not in out, out
    assert "keep" in out and "https://dl" not in out


@pytest.mark.parametrize("op", [o for o in NO_REVEAL if o["cls"] != "read"], ids=ids([o for o in NO_REVEAL if o["cls"] != "read"]))
async def test_link_fields_are_also_dropped_by_changing_and_restricted_tools(op):
    use(httpx.Response(200, json={"id": 1, **LINKS}))
    out = await raw(op, args_for(op))
    assert "S-link" not in out and "hook.example" not in out


@pytest.mark.parametrize("op", NO_REVEAL, ids=ids(NO_REVEAL))
async def test_secrets_are_not_in_error_messages_or_logs(op, caplog):
    caplog.set_level(logging.DEBUG)
    for status in (400, 500):
        use(httpx.Response(status, json={"message": "bad", "authKey": "S-auth", "token": "S-tok", "installKey": "S-install"}))
        out = await raw(op, args_for(op))
        assert "S-" not in out and "api-key-123" not in out
    assert "S-" not in caplog.text and "api-key-123" not in caplog.text


@pytest.mark.parametrize("op", REVEAL, ids=ids(REVEAL))
async def test_a_reveal_tool_does_not_log_or_report_the_secret(op, caplog):
    caplog.set_level(logging.DEBUG)
    use(httpx.Response(200, json={"installKey": "S-install", "downloadUrl": "https://dl.example/S-url"}))
    out = await raw(op, args_for(op))
    assert "S-install" in out  # returned here, and only here
    assert "S-" not in caplog.text and "api-key-123" not in caplog.text
    for status in (400, 500):
        use(httpx.Response(status, json={"message": "bad", "installKey": "S-install", "password": "S-pw"}))
        out = await raw(op, args_for(op))
        assert "S-" not in out
    assert "S-" not in caplog.text


# ---- the eight tools that return a secret in clear text

def test_the_eight_reveal_tools_are_the_known_ones():
    assert sorted(key(o) for o in REVEAL) == sorted(W.REVEALS)
    assert {o["cls"] for o in REVEAL} <= {"restricted_read", "high_risk"}
    assert all(o["cls"] in G.SERVED for o in REVEAL)


@pytest.mark.parametrize("op", REVEAL, ids=ids(REVEAL))
def test_a_reveal_tool_starts_by_saying_so(op):
    tool = APP._tool_manager.get_tool(op["name"])
    assert tool.description.startswith("Returns a password / secret in plain text.")
    assert tool.meta["requiresExplicitGrant"] is True and W.NOT_TESTED in tool.description
    others = [o for o in REGISTERED if o not in REVEAL]
    assert not [o["name"] for o in others if "plain text" in APP._tool_manager.get_tool(o["name"]).description]


PLAIN = {"downloadUrl": "https://dl.example/PLAIN-url?sig=1", "installKey": "PLAIN-install", "password": "PLAIN-pw",
         "nested": [{"authKey": "PLAIN-auth", "name": "keep"}], "count": 2}


@pytest.mark.parametrize("op", REVEAL, ids=ids(REVEAL))
async def test_a_reveal_tool_returns_the_secret_in_plain_text(op):
    up = use(httpx.Response(200, json=PLAIN))
    assert await call(op, args_for(op)) == PLAIN
    assert len(up.requests) == 1


@pytest.mark.parametrize("op", NO_REVEAL, ids=ids(NO_REVEAL))
async def test_the_same_payload_never_comes_out_of_another_tool(op):
    use(httpx.Response(200, json=PLAIN))
    out = await raw(op, args_for(op))
    assert "PLAIN" not in out and "dl.example" not in out


@pytest.mark.parametrize("op", REVEAL, ids=ids(REVEAL))
async def test_a_cut_reveal_answer_says_it_has_no_paging(op):
    use(httpx.Response(200, json={"rows": [{"blob": "z" * 500} for _ in range(60)]}))
    out = await call(op, args_for(op))
    assert out["truncated"] is True and "no paging" in out["note"] and "pageNumber" not in json.dumps(out["note"])
    assert "how_to_continue" not in out


def test_the_auth_key_rotation_is_a_create_that_needs_an_answer():
    (op,) = [o for o in REVEAL if key(o) == "Organization/OrganizationUpdateAuthKeyById"]
    assert op["review"]["create"] and "cannot be restored" in op["review"]["desc"]


# ---- the scrub itself

def test_no_tool_filter_name_is_a_withheld_name():
    """A parameter named like a withheld field (a sort, filter or include) would let the caller steer or infer it."""
    named = [(o["name"], p["py"]) for o in REGISTERED for p in o["params"] if _dropped(p["wire"]) or _dropped(p["py"])]
    reveal = next(o for o in REGISTERED if key(o) == "ComputerGroup/ComputerGroupGetForDownload")["name"]
    audit = next(o for o in REGISTERED if key(o) == "SystemAudit/SystemAuditGetLoginAttemptFiltersForHealthCenter")["name"]
    sample = next(o for o in REGISTERED if key(o) == "Computer/ComputerSamplePathDownload")["name"]
    # install_key and auth_key are inputs of reveal tools; after_keys is a keyset paging cursor, not a field
    assert sorted(named) == sorted([(reveal, "install_key"), (audit, "after_keys"), (sample, "auth_key")])


N_PATTERN = re.compile(N.DROP_PATTERN, re.I)


def _dropped(name):  # slim() matches the lower-cased key
    return bool(N_PATTERN.search(name.lower()))


MUST_DROP = """password userPassword apiSecret clientSecret secretKey licenseKey installKey authKey key access_key_id
api_key privateKey downloadUrl access_token refreshToken pwd otp credentials access_key_id""".split()
KEEP = "keyboard monkey turkey name id computerId organizationName linkedPolicyId computerName keyId".split()


@pytest.mark.parametrize("name", MUST_DROP)
def test_secret_names_are_dropped(name):
    assert _dropped(name), name


@pytest.mark.parametrize("name", KEEP)
def test_plain_names_are_kept(name):
    assert not _dropped(name), name


def test_the_scrub_is_deep_and_goes_through_lists():
    data = {"a": [{"b": {"installKey": "S", "ok": 1}}], "downloadUrl": "S", "n": {"password": ["S"]}, "name": "x"}
    out = json.loads(G.render(data))
    assert "S" not in json.dumps(out) and out["a"][0]["b"]["ok"] == 1 and out["name"] == "x"


def test_name_value_pairs_hide_a_secret_value():
    out = json.loads(G.render({"settings": [{"name": "installKey", "value": "SECRET"}, {"name": "color", "value": "blue"}]}))
    assert "SECRET" not in json.dumps(out) and "blue" in json.dumps(out)


def test_link_fields_are_dropped_for_changing_tools_only():
    data = {"webhookUrl": "u", "links": ["l"], "name": "n", "monkey": 1, "hyperlink": 2}
    assert N._drop_urls(data) == {"name": "n", "monkey": 1, "hyperlink": 2}


POST_READS = [o for o in REGISTERED if o["cls"] in ("read", "restricted_read") and o["method"] == "POST"]


@pytest.mark.parametrize("op", POST_READS[:3], ids=ids(POST_READS[:3]))
async def test_a_read_post_failure_does_not_talk_about_a_change(op):
    for reply in (httpx.Response(500), httpx.Response(429), _raise(httpx.ReadTimeout("t"))):
        use(reply)
        msg = (await call(op, args_for(op)))["error"]["message"]
        assert "The change" not in msg


# ---- review fixes: camelCase names, pairs, overwrites, logs, downloads

CAMEL_SECRETS = "sessionKey enrollmentKey ProxyPwd agentOtp proxyPass proxyAuth computerKey secureKey".split()
HARMLESS = "monkey keyboard turkey hotkeyCount description bypass passed linkSpeed".split()
PAIR_LEAKS = [{"key": "Password", "value": "S-x"}, {"settingName": "proxyPassword", "settingValue": "S-x"},
              {"name": "Install Key", "value": "S-x"}, {"fieldName": "api-key", "display": "S-x"}]
PLAIN_READ = next(o for o in READS if o["method"] == "GET")
PLAIN_RESTRICTED = next(o for o in RESTRICTED if o["name"] not in N._REVEAL_NAMES)
PLAIN_WRITE = next(o for o in WRITES if o["name"] not in N._REVEAL_NAMES and not o["review"]["create"])
SHAPED = [PLAIN_READ, PLAIN_RESTRICTED, PLAIN_WRITE]


@pytest.mark.parametrize("op", SHAPED, ids=ids(SHAPED))
async def test_camel_case_secret_names_are_dropped_and_harmless_ones_kept(op):
    secret_row = {n: "S-" + n for n in CAMEL_SECRETS}
    harmless_row = {n: "keep-" + n for n in HARMLESS if not (n == "linkSpeed" and op["cls"] != "read")}
    use(httpx.Response(200, json={"data": [{**secret_row, **harmless_row}], "wrapper": {**secret_row, "id": 5}}))
    out = await raw(op, args_for(op))
    assert "S-" not in out, out
    for n in harmless_row:
        assert "keep-" + n in out, (n, out)


async def test_a_link_name_is_only_dropped_where_links_are():
    use(httpx.Response(200, json={"linkSpeed": "fast", "id": 1}))
    assert "fast" in await raw(PLAIN_READ, args_for(PLAIN_READ))
    assert "fast" not in await raw(PLAIN_WRITE, args_for(PLAIN_WRITE))


@pytest.mark.parametrize("pair", PAIR_LEAKS)
@pytest.mark.parametrize("op", SHAPED, ids=ids(SHAPED))
async def test_a_name_value_pair_naming_a_secret_loses_its_value(op, pair):
    use(httpx.Response(200, json={"settings": [pair, {"key": "color", "value": "keep-blue"}], "id": 1}))
    out = await raw(op, args_for(op))
    assert "S-x" not in out and "keep-blue" in out, out


@pytest.mark.parametrize("pair", PAIR_LEAKS)
def test_pairs_are_dropped_by_shape_for_every_class(pair):
    for op in SHAPED:
        out = N.shape(op, {}, {"rows": [pair]})
        assert "S-x" not in out, (op["cls"], out)


async def test_a_reveal_tool_keeps_its_pairs():
    op = next(o for o in REVEAL if o["method"] == "GET")
    use(httpx.Response(200, json={"key": "Password", "value": "S-x"}))
    assert await call(op, args_for(op)) == {"key": "Password", "value": "S-x"}


OVERWRITE_KEYS = ["Tag/TagUpdate", "RingfencePolicy/ConvertLegacyRingfencePolicy/{applicationId}",
                  "ApprovalRequest/ApprovalRequestUpdateForTakeOwnership"]


@pytest.mark.parametrize("path", OVERWRITE_KEYS)
def test_overwriting_operations_are_marked_destructive(path):
    (op,) = [o for o in REGISTERED if key(o) == path]
    a = APP._tool_manager.get_tool(op["name"]).annotations
    assert op["name"] in N.OVERWRITES
    assert a.destructiveHint is True and a.readOnlyHint is False


def test_only_the_overwrites_are_added_to_the_destructive_set():
    assert {key(o) for o in OPS if o["name"] in N.OVERWRITES} == set(OVERWRITE_KEYS)


async def test_no_info_log_carries_the_install_key(caplog):
    op = next(o for o in REVEAL if key(o) == "ComputerGroup/ComputerGroupGetForDownload")
    caplog.set_level(logging.INFO)
    use(httpx.Response(200, json={"ok": 1}))
    args = args_for(op) | {"install_key": "S-INSTALLKEY"}
    await raw(op, args)
    assert "S-INSTALLKEY" not in caplog.text and "api-key-123" not in caplog.text
    assert logging.getLogger("httpx").getEffectiveLevel() >= logging.WARNING


@pytest.mark.parametrize("status", [400, 404, 500])
async def test_an_error_message_echoing_the_install_key_is_redacted(status):
    op = next(o for o in REVEAL if key(o) == "ComputerGroup/ComputerGroupGetForDownload")
    use(httpx.Response(status, json={"message": "Unknown installKey S-INSTALLKEY"}))
    out = await raw(op, args_for(op) | {"install_key": "S-INSTALLKEY"})
    assert "S-INSTALLKEY" not in out and "error" in out


DOWNLOADS = {k: next(o for o in OPS if key(o) == k) for k in (
    "Computer/ComputerGetDownload", "Computer/ComputerSignedScriptDownload",
    "Computer/ComputerUnSignedScriptDownload", "Computer/ComputerSamplePathDownload")}


def test_the_download_tools_are_restricted_reveal_tools_without_the_stream():
    assert all(o["cls"] == "restricted_read" and o["name"] in N._REVEAL_NAMES and o in REGISTERED for o in DOWNLOADS.values())
    assert not [o for o in OPS if "DownloadStream" in o["path"] and o["name"] in APP._tool_manager._tools]
    assert {DOWNLOADS[k]["method"] for k in DOWNLOADS} == {"POST", "GET"}
    assert DOWNLOADS["Computer/ComputerGetDownload"]["method"] == "POST"


@pytest.mark.parametrize("path", list(DOWNLOADS))
def test_a_download_tool_describes_itself_as_a_secret_reveal(path):
    op = DOWNLOADS[path]
    tool = APP._tool_manager.get_tool(op["name"])
    assert tool.description.startswith("Returns a password / secret in plain text.")
    assert tool.meta["requiresExplicitGrant"] is True and tool.annotations.readOnlyHint is True


@pytest.mark.parametrize("path", list(DOWNLOADS))
async def test_a_download_tool_is_refused_without_the_grant(path):
    op = DOWNLOADS[path]
    up = use(httpx.Response(200, json={}))
    STATE["grant"] = lambda n: n != op["name"]
    assert (await call(op, args_for(op)))["error"]["code"] == "unauthorized"
    assert up.requests == []


async def test_the_download_post_sends_its_body_to_the_right_path():
    op = DOWNLOADS["Computer/ComputerGetDownload"]
    up = use(httpx.Response(200, json={"installKey": "S-ik", "downloadUrl": "https://dl.example/x"}))
    body = {"platform": 1, "groupName": "g", "fileType": "exe", "brand": "b"}
    out = await call(op, {"body": body})
    (req,) = up.requests
    assert req.method == "POST" and req.url.path == "/portalapi/Computer/ComputerGetDownload"
    assert json.loads(req.content) == body and req.headers["authorization"] == "api-key-123"
    assert out == {"installKey": "S-ik", "downloadUrl": "https://dl.example/x"}


async def test_the_download_post_needs_its_required_body_fields():
    op = DOWNLOADS["Computer/ComputerGetDownload"]
    up = use(httpx.Response(200, json={}))
    assert "error" in await call(op, {"body": {"brand": "b"}})
    assert "error" in await call(op, {})
    assert up.requests == []


@pytest.mark.parametrize("path", ["Computer/ComputerSignedScriptDownload", "Computer/ComputerUnSignedScriptDownload"])
async def test_the_script_downloads_are_gets_with_a_brand_query(path):
    op = DOWNLOADS[path]
    up = use(httpx.Response(200, json={"script": "install S-key"}))
    out = await call(op, {"brand": "acme"})
    (req,) = up.requests
    assert req.method == "GET" and req.url.path == "/portalapi/" + path and req.url.params["brand"] == "acme"
    assert not req.content and "S-key" in json.dumps(out)


async def test_the_sample_path_download_needs_auth_key_and_sends_it_as_a_query():
    op = DOWNLOADS["Computer/ComputerSamplePathDownload"]
    assert any(p["py"] == "auth_key" and p["req"] and p["wire"] == "authKey" and p["loc"] == "query" for p in op["params"])
    up = use(httpx.Response(200, json={"text": "S-batch"}))
    assert "error" in await call(op, {})
    assert up.requests == []
    out = await call(op, {"auth_key": "S-KEY", "brand": "acme"})
    (req,) = up.requests
    assert req.method == "GET" and req.url.params["authKey"] == "S-KEY" and req.url.params["brand"] == "acme"
    assert "S-batch" in json.dumps(out)


@pytest.mark.parametrize("op", list(DOWNLOADS.values()), ids=list(DOWNLOADS))
async def test_the_download_secret_appears_only_in_the_download_tools(op, caplog):
    caplog.set_level(logging.INFO)
    payload = {"installKey": "PLAIN-ik", "downloadUrl": "https://dl.example/PLAIN", "script": "PLAIN"}
    use(httpx.Response(200, json=payload))
    assert "PLAIN-ik" in await raw(op, args_for(op))
    assert "PLAIN" not in caplog.text
    for other in NO_REVEAL:
        use(httpx.Response(200, json=payload))
        assert "PLAIN-ik" not in await raw(other, args_for(other))
        break
    use(httpx.Response(500, json={"message": "PLAIN-ik failed"}))
    assert "api-key-123" not in await raw(op, args_for(op))


async def test_the_action_log_file_download_details_needs_its_id():
    op = next(o for o in OPS if key(o) == "ActionLog/ActionLogGetFileDownloadDetailsById")
    assert "e_action_log_id" in op["review"]["req_params"]
    assert "e_action_log_id" in APP._tool_manager.get_tool(op["name"]).parameters["required"]
