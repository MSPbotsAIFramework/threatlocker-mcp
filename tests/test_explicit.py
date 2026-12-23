"""Tools shipped switched off, over HTTP as a gateway or the Context Engine calls this server."""
import json

import httpx
import pytest
from starlette.testclient import TestClient

from test_generated_writes import args_for
from threatlocker_mcp.__main__ import build_http_app
from threatlocker_mcp.server import create_mcp_server
from threatlocker_mcp.tools import explicit
from threatlocker_mcp.tools import generated as G
from threatlocker_mcp.tools.generated_ops import OPS

SECRET = "threatlocker_organizations_get_auth_key"
SERVED_OPS = [op for op in OPS if op["cls"] in G.SERVED and op["name"] not in G.EXCLUDED]
GATED = {op["name"] for op in SERVED_OPS} | {SECRET}
CREDS = {
    "X-ThreatLocker-Api-Key": "k",
    "X-ThreatLocker-Instance": "g",
    "X-ThreatLocker-Organization-Id": "00000000-0000-0000-0000-000000000001",
}
OPEN = {explicit.HEADER: "1"}


@pytest.fixture(scope="module")
def rpc():
    sent = []

    async def send(client, request, **kw):
        sent.append(request)
        return httpx.Response(200, json={"id": "x", "key": "the-key"}, request=request)

    mp = pytest.MonkeyPatch()
    mp.setattr(httpx.AsyncClient, "send", send)
    with TestClient(build_http_app(create_mcp_server(check_grant=explicit.opened))) as client:

        def call(method, params=None, headers=None):
            r = client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}},
                headers={"Accept": "application/json, text/event-stream", **CREDS, **(headers or {})},
            )
            assert r.status_code == 200, r.text
            data = [line[5:] for line in r.text.splitlines() if line.startswith("data:")]
            return json.loads(data[-1] if data else r.text)["result"]

        call.sent = sent
        yield call
    mp.undo()


@pytest.fixture(autouse=True)
def _clear(rpc):
    rpc.sent.clear()


def tools(result):
    return {t["name"]: t for t in result["tools"]}


def test_all_four_classes_are_gated():
    assert {op["cls"] for op in SERVED_OPS} == {"read", "restricted_read", "write", "high_risk"}
    assert len(GATED) == 88


def test_listed_only_with_the_header(rpc):
    before = tools(rpc("tools/list"))
    assert before and not GATED & set(before)
    for value in ("0", "true", ""):
        assert set(tools(rpc("tools/list", headers={explicit.HEADER: value}))) == set(before)
    after = tools(rpc("tools/list", headers=OPEN))
    assert set(after) == set(before) | GATED
    assert all(after[n]["_meta"][explicit.MARK] is True for n in GATED)
    assert {n: after[n] for n in before} == before  # the tools in use are listed exactly as before
    assert set(tools(rpc("tools/list"))) == set(before)  # nothing leaks into the next request


def test_every_class_is_listed_with_the_header_and_hidden_without(rpc):
    with_header = tools(rpc("tools/list", headers=OPEN))
    without = tools(rpc("tools/list"))
    for cls in ("read", "restricted_read", "write", "high_risk"):
        names = {op["name"] for op in SERVED_OPS if op["cls"] == cls}
        assert names and names <= set(with_header) and not names & set(without), cls
    for op in SERVED_OPS:
        assert "confirm" not in with_header[op["name"]]["inputSchema"]["properties"]


@pytest.mark.parametrize("op", SERVED_OPS, ids=lambda o: o["name"].split("portalapi_", 1)[-1])
def test_every_generated_tool_runs_only_with_the_header(rpc, op):
    args = args_for(op)
    refused = rpc("tools/call", {"name": op["name"], "arguments": args})
    assert refused["isError"] and "Unknown tool" in refused["content"][0]["text"]
    # a header that is not exactly "1" opens nothing
    refused = rpc("tools/call", {"name": op["name"], "arguments": args}, {explicit.HEADER: "true"})
    assert refused["isError"] and "Unknown tool" in refused["content"][0]["text"]
    assert not rpc.sent
    out = rpc("tools/call", {"name": op["name"], "arguments": args}, OPEN)
    assert not out.get("isError"), out
    assert len(rpc.sent) == 1


def test_the_hand_written_secret_tool_runs_only_with_the_header(rpc):
    refused = rpc("tools/call", {"name": SECRET, "arguments": {}})
    assert refused["isError"] and "Unknown tool" in refused["content"][0]["text"]
    assert not rpc.sent
    rpc("tools/call", {"name": SECRET, "arguments": {}}, OPEN)
    assert len(rpc.sent) == 1


@pytest.mark.parametrize("cls", ["write", "high_risk", "restricted_read"])
def test_a_refused_call_is_the_same_as_for_a_tool_that_does_not_exist(rpc, cls):
    name = next(op["name"] for op in SERVED_OPS if op["cls"] == cls)
    gone = rpc("tools/call", {"name": name + "_nope", "arguments": {}})
    refused = rpc("tools/call", {"name": name, "arguments": {}})
    assert refused["isError"] and gone["isError"]
    assert refused["content"][0]["text"].replace(name, "X") == gone["content"][0]["text"].replace(name + "_nope", "X")


def test_a_tool_in_use_runs_without_the_header(rpc):
    rpc("tools/call", {"name": "threatlocker_organizations_for_move_computers", "arguments": {}})
    assert len(rpc.sent) == 1


def test_nothing_is_open_outside_a_request():
    assert explicit.opened() is False
