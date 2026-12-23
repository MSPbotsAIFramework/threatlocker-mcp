"""Independent re-verification: secret-key scrub, empty 2xx on creates, served reads unchanged, one request per write."""
import json

import httpx
import pytest

from test_verify_writes import (  # noqa: F401  (helpers and the autouse fixture)
    ALL, APP, PREP, RESTR, WRITES, NAMES, _fast, call, good_args, mk_app, upstream,
)
from threatlocker_mcp.tools import generated as G
from threatlocker_mcp.tools.generated_ops import OPS
from threatlocker_mcp.tools.generated_writes import REVIEW, SECRET_KEY

CREATES = [o for o in WRITES if o["review"]["create"]]
READS = [o for o in OPS if o["cls"] == "read" and o["status"] == "ready"]

MUST_SCRUB = """password userPassword apiSecret clientSecret secretKey licenseKey installKey installationKey authKey
key keyId key_id access_key_id api_key apikey x-api-key privateKey sshKey encryptionKey organizationKey computerGroupKey
url uri link links downloadUrl downloadURL InstallerUrl sasUri webhookUrl callbackUrl fileUrl access_token refreshToken
sasToken pwd otp credentials""".split()

KEEP = "keyboard monkey turkey name id computerId organizationName linkedPolicyId unlink hyperlink computerName".split()

# Plausible secret-bearing names the matcher lets through (reported as findings, not asserted as failures).
LEAKS = "agentkey hotkey computergroupkey signature passcode pass cookie jwt psk href connectionString authorization".split()


@pytest.mark.parametrize("name", MUST_SCRUB)
def test_secret_names_scrubbed(name):
    assert SECRET_KEY.search(name), name


@pytest.mark.parametrize("name", KEEP)
def test_plain_names_kept(name):
    assert not SECRET_KEY.search(name), name


def test_report_leaks():
    print("NOT SCRUBBED:", [n for n in LEAKS if not SECRET_KEY.search(n)])


def test_scrub_is_deep_and_through_lists():
    data = {"a": [{"b": {"installKey": "S", "ok": 1}}], "downloadUrl": "S", "n": {"links": ["S"]}, "name": "x"}
    out = G._scrub(data)
    assert "S" not in json.dumps(out) and out["a"][0]["b"]["ok"] == 1 and out["name"] == "x"


def test_name_value_pairs_are_not_scrubbed():
    # known gap: a secret carried as a value under a neutral key
    out = G._scrub({"settings": [{"name": "installKey", "value": "SECRET"}]})
    print("PAIR LEAK:", "SECRET" in json.dumps(out))


@pytest.mark.parametrize("op", RESTR[:3] + WRITES[:3], ids=lambda o: o["name"])
async def test_response_secret_keys_removed(op):
    body = {"installKey": "SECRET1", "downloadUrl": "SECRET2", "rows": [{"apiToken": "SECRET3", "name": "keep"}]}
    upstream(httpx.Response(200, json=body))
    out = json.dumps(await call(op))
    assert "SECRET" not in out and "keep" in out


@pytest.mark.parametrize("op", READS[:20], ids=lambda o: o["name"])
async def test_served_reads_not_scrubbed(op):
    assert "review" not in op
    upstream(httpx.Response(200, json={"installKey": "V1", "url": "V2", "name": "n"}))
    out = await call(op, {p["py"]: 7 if p["type"] != "string" else "7" for p in op["params"] if p["req"]})
    assert "V1" in json.dumps(out) and "V2" in json.dumps(out)


def test_five_creates():
    assert sorted(o["path"].split("/portalapi/")[1] for o in CREATES) == sorted([
        "MaintenanceMode/MaintenanceModeInsert", "SaveSearch/SaveSearchInsert", "SaveSearch/SaveSearchTQLInsert",
        "ScheduledAgentAction", "UploadRequest/UploadRequestInsert"])


@pytest.mark.parametrize("raw", [b"", b"  \n", b"null"])
@pytest.mark.parametrize("status", [200, 201, 202])
@pytest.mark.parametrize("op", CREATES, ids=NAMES(CREATES))
async def test_empty_2xx_create_is_unknown(op, status, raw):
    seen = upstream(httpx.Response(status, content=raw))
    out = await call(op)
    assert out["error"]["retryable"] is False
    assert "may have been carried out" in out["error"]["message"]
    assert len(seen) == 1


@pytest.mark.parametrize("op", CREATES, ids=NAMES(CREATES))
async def test_204_and_real_body_create_ok(op):
    upstream(httpx.Response(204))
    assert "error" not in await call(op)
    upstream(httpx.Response(200, json={"id": "new"}))
    assert "new" in json.dumps(await call(op))


@pytest.mark.parametrize("op", [o for o in WRITES if not o["review"]["create"]][:12], ids=lambda o: o["name"])
async def test_empty_200_non_create_ok(op):
    upstream(httpx.Response(200, content=b""))
    assert "error" not in await call(op)


@pytest.mark.parametrize("op", WRITES, ids=NAMES(WRITES))
async def test_one_request_on_429_and_5xx(op):
    for st, retry in ((429, True), (500, False)):
        seen = upstream(httpx.Response(st))
        err = (await call(op))["error"]
        assert len(seen) == 1 and err["retryable"] is retry


@pytest.mark.parametrize("op", WRITES, ids=NAMES(WRITES))
async def test_timeout_once_not_retryable(op):
    seen = upstream(httpx.ReadTimeout("t"))
    err = (await call(op))["error"]
    assert len(seen) == 1 and err["retryable"] is False and "may have been carried out" in err["message"]


@pytest.mark.parametrize("op", PREP, ids=NAMES(PREP))
async def test_gated_without_grant(op):
    seen = upstream(httpx.Response(200, json={}))
    assert (await call(op, app=mk_app(grant=lambda n: False)))["error"]["code"] == "unauthorized"
    assert not seen


def test_served_default_is_reads_only_and_tool_set_unchanged():
    app = mk_app(served=G.SERVED)
    assert set(app._tool_manager._tools) == {o["name"] for o in READS}
