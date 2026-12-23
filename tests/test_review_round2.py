"""Fixes from the second independent review."""
import re

import httpx

from threatlocker_mcp import api_client
from threatlocker_mcp.tools import generated_notes as N
from threatlocker_mcp.tools import generated_writes as W


def test_more_secret_names_are_dropped():
    for name in ("hmacKey", "certKey", "pskKey", "keyString", "unlockCode", "uninstallCode", "mfaCode", "pin", "salt", "authorization"):
        assert re.search(N.DROP_PATTERN, name.lower(), re.I), name
    for name in ("sortkey", "regkey", "computername", "authtype", "bypassreason"):
        assert not re.search(N.DROP_PATTERN, name, re.I), name


def test_more_pair_shapes_lose_the_value():
    assert N._drop_pairs({"setting": "proxy-password", "val": "S7"}) == {"setting": "proxy-password"}
    assert N._drop_pairs({"parameterName": "installKey", "parameterValue": "S8"}) == {"parameterName": "installKey"}
    assert N._drop_pairs({"title": "color", "val": "blue"}) == {"title": "color", "val": "blue"}


def test_platform_may_be_empty_for_the_installer_download():
    review = W.REVIEW["Computer/ComputerGetDownload"]
    assert W._body_problem(review, {"platform": "", "groupName": "G", "fileType": "mac"}) is None


def test_error_scrub_keeps_the_vendor_reason_and_hides_the_key():
    resp = httpx.Response(400, json={"message": "Invalid at position 5 of 25 items ref 2024; key abcdef123456 / ABCDEF123456 / a%20b+c"})
    msg = api_client._error_message(resp, "p", ["abcdef123456", "a b c"])
    assert "position 5 of 25 items ref 2024" in msg and "abcdef123456" not in msg.lower() and "***" in msg
