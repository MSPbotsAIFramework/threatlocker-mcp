"""Tools shipped switched off, over HTTP as a gateway or the Context Engine calls this server."""
import json

import httpx
import pytest
from starlette.testclient import TestClient

from threatlocker_mcp.__main__ import build_http_app
from threatlocker_mcp.server import create_mcp_server
from threatlocker_mcp.tools import explicit
from threatlocker_mcp.tools.generated_ops import OPS

SECRET = "threatlocker_organizations_get_auth_key"
GATED = {op["name"] for op in OPS if op["cls"] == "read"} | {SECRET}
CREDS = {
    "X-ThreatLocker-Api-Key": "k",
    "X-ThreatLocker-Instance": "g",
    "X-ThreatLocker-Organization-Id": "00000000-0000-0000-0000-000000000001",
}
OPEN = {explicit.HEADER: "1"}


@pytest.fixture
def rpc(monkeypatch):
    sent = []

    async def send(client, request, **kw):
        sent.append(request)
        return httpx.Response(200, json={"key": "the-key"}, request=request)

    monkeypatch.setattr(httpx.AsyncClient, "send", send)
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


def tools(result):
    return {t["name"]: t for t in result["tools"]}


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


PLAIN = next(
    op["name"] for op in OPS if op["cls"] == "read" and not op["body"] and not any(p["req"] for p in op["params"])
)


@pytest.mark.parametrize("name", [SECRET, PLAIN])
def test_run_only_with_the_header(rpc, name):
    refused = rpc("tools/call", {"name": name, "arguments": {}})
    assert refused["isError"] and "Unknown tool" in refused["content"][0]["text"]
    assert not rpc.sent
    rpc("tools/call", {"name": name, "arguments": {}}, OPEN)
    assert len(rpc.sent) == 1


def test_a_tool_in_use_runs_without_the_header(rpc):
    rpc("tools/call", {"name": "threatlocker_organizations_for_move_computers", "arguments": {}})
    assert len(rpc.sent) == 1


def test_nothing_is_open_outside_a_request():
    assert explicit.opened() is False


@pytest.mark.parametrize("cls", ["write", "high_risk", "restricted_read"])
def test_the_header_does_not_open_writes_or_secrets(rpc, cls):
    for name in [op["name"] for op in OPS if op["cls"] == cls]:
        assert rpc("tools/call", {"name": name, "arguments": {"confirm": True}}, OPEN)["isError"]
    assert not rpc.sent
