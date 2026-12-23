# Copyright 2026 MSPbots.ai
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Write calls: sent once, never redirected, and an unknown outcome says so."""

import httpx
import pytest

from test_approvals_write import CREDS, PENDING_DTO, REQUEST_ID, Recorder, _call
from threatlocker_mcp import api_client

WRITES = [
    ("threatlocker_approvals_approve", {"approvalRequestId": REQUEST_ID}, "ApprovalRequest/ApprovalRequestAuthorizeForPermitById"),
    ("threatlocker_approvals_reject", {"approvalRequestId": REQUEST_ID, "reason": "x"}, "ApprovalRequest/ApprovalRequestUpdateForReject"),
    ("threatlocker_approvals_ignore", {"approvalRequestId": REQUEST_ID, "reason": "x"}, "ApprovalRequest/ApprovalRequestUpdateForIgnore"),
    ("threatlocker_ringfence_opt_in", {}, "RingfencePolicy/OptIn"),
]
GET_DTO = {"GET ApprovalRequest/ApprovalRequestGetById": PENDING_DTO}


def _raise(exc):
    def reply(request):
        raise exc

    return reply


UNKNOWN = {
    "5xx": lambda r: httpx.Response(503),
    "500_body": lambda r: httpx.Response(500, json={"message": "boom"}),
    "timeout": _raise(httpx.ReadTimeout("slow")),
    "disconnect": _raise(httpx.RemoteProtocolError("closed")),
    "redirect": lambda r: httpx.Response(302, headers={"Location": "https://example.com/login"}),
}


@pytest.mark.parametrize("case", list(UNKNOWN))
@pytest.mark.parametrize("tool,args,path", WRITES)
async def test_unknown_outcome_says_it_may_have_run(monkeypatch, tool, args, path, case):
    rec = Recorder(GET_DTO | {f"POST {path}": UNKNOWN[case]})
    result = await _call(monkeypatch, rec, tool, args)
    message = result["error"]["message"].lower()
    assert "may have been carried out already" in message
    assert "check" in message
    assert result["error"]["retryable"] is False
    assert len(rec.calls(path)) == 1
    if case == "redirect":
        assert len(rec.requests) == len(rec.calls(path)) + len(rec.calls("ApprovalRequest/ApprovalRequestGetById"))


@pytest.mark.parametrize("tool,args,path", WRITES)
async def test_redirect_is_not_followed(monkeypatch, tool, args, path):
    seen = []

    def reply(request):
        seen.append(str(request.url))
        if request.url.host == "example.com":
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(307, headers={"Location": "https://example.com/elsewhere"})

    rec = Recorder(GET_DTO | {f"POST {path}": reply})
    result = await _call(monkeypatch, rec, tool, args)
    assert "error" in result
    assert not any("example.com" in u for u in seen)


@pytest.mark.parametrize("tool,args,path", WRITES)
async def test_429_says_not_carried_out_and_is_retryable(monkeypatch, tool, args, path):
    rec = Recorder(GET_DTO | {f"POST {path}": lambda r: httpx.Response(429, json={"message": "slow down"})})
    result = await _call(monkeypatch, rec, tool, args)
    assert result["error"]["code"] == "rate_limited"
    assert result["error"]["retryable"] is True
    message = result["error"]["message"].lower()
    assert "not carried out" in message
    assert "send again" in message
    assert len(rec.calls(path)) == 1


@pytest.mark.parametrize("tool,args,path", WRITES)
async def test_other_4xx_gives_the_vendor_reason(monkeypatch, tool, args, path):
    rec = Recorder(GET_DTO | {f"POST {path}": lambda r: httpx.Response(400, json={"message": "Request is already resolved"})})
    result = await _call(monkeypatch, rec, tool, args)
    assert result["error"]["code"] == "invalid_argument"
    assert "Request is already resolved" in result["error"]["message"]
    assert "may have been carried out" not in result["error"]["message"]
    assert result["error"]["retryable"] is False


@pytest.mark.parametrize("tool,args,path", WRITES)
async def test_empty_success_body_is_still_success(monkeypatch, tool, args, path):
    rec = Recorder(GET_DTO | {f"POST {path}": lambda r: httpx.Response(200)})
    result = await _call(monkeypatch, rec, tool, args)
    assert "error" not in result


async def test_failed_first_get_writes_nothing(monkeypatch):
    rec = Recorder({"GET ApprovalRequest/ApprovalRequestGetById": lambda r: httpx.Response(503)})
    result = await _call(monkeypatch, rec, "threatlocker_approvals_reject", {"approvalRequestId": REQUEST_ID, "reason": "x"})
    assert "error" in result
    assert "may have been carried out" not in result["error"]["message"]
    assert rec.calls("ApprovalRequest/ApprovalRequestUpdateForReject") == []


async def test_reads_still_retry_and_keep_their_message(monkeypatch):
    rec = Recorder({"GET ApprovalRequest/ApprovalRequestGetById": lambda r: httpx.Response(503)})
    result = await _call(monkeypatch, rec, "threatlocker_approvals_get", {"approvalRequestId": REQUEST_ID})
    assert "may have been carried out" not in result["error"]["message"]
    assert len(rec.calls("ApprovalRequest/ApprovalRequestGetById")) == 3
    assert result["error"]["retryable"] is True


async def test_client_never_follows_redirects_on_a_write(monkeypatch):
    seen = {}

    def handler(request):
        return httpx.Response(200, json={})

    http = httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=True)
    orig = http.request

    async def spy(method, url, **kw):
        seen.update(kw)
        return await orig(method, url, **kw)

    http.request = spy
    client = api_client.ThreatLockerClient(CREDS, http)
    await client.post("RingfencePolicy/OptIn", None, idempotent=False)
    assert seen.get("follow_redirects") is False


@pytest.mark.parametrize("status", [301, 307, 308, 500, 502])
@pytest.mark.parametrize("tool,args,path", WRITES)
async def test_unknown_status_is_not_retryable(monkeypatch, tool, args, path, status):
    rec = Recorder(GET_DTO | {f"POST {path}": lambda r: httpx.Response(status, headers={"Location": "https://example.com/x"})})
    result = await _call(monkeypatch, rec, tool, args)
    assert result["error"]["retryable"] is False
    assert "may have been carried out already" in result["error"]["message"]
    assert len(rec.calls(path)) == 1


@pytest.mark.parametrize("tool,args,path", WRITES)
async def test_timeout_is_not_retryable(monkeypatch, tool, args, path):
    rec = Recorder(GET_DTO | {f"POST {path}": _raise(httpx.ReadTimeout("slow"))})
    result = await _call(monkeypatch, rec, tool, args)
    assert result["error"]["retryable"] is False
    assert len(rec.calls(path)) == 1
