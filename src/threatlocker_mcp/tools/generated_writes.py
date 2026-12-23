"""Review of the generated tools that change data or read restricted data.

One entry per operation, keyed by the path after /portalapi/. The vendor spec marks no field as required, so
`req_params` / `req_body` are the minimum without which the call cannot mean anything; they are checked here
before anything is sent. `desc` says what changes and whether it can be undone.

status: ready     registered (off unless the caller asks for it)
        gone      superseded by a newer operation of the vendor
        duplicate a hand-written tool already covers it
"""
import re

NOT_TESTED = "[not yet tested with a live account]"

# Keys whose values are never passed on, wherever they appear in a response.
_SECRET_SUBSTR = ("password", "passwd", "passphrase", "token", "secret", "credential")
_SECRET_WORDS = {"key", "keys", "pwd", "otp", "url", "uri", "link", "links"}
_SECRET_RUNON = ("authkey", "installkey", "apikey", "privatekey", "accesskey", "licensekey", "downloadurl", "loginurl")
_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")


class _SecretKey:
    """A name is secret when it holds password/token/secret/credential/passphrase anywhere, or has key, pwd, otp, url or link as
    a whole camel/snake word (licenseKey, access_key_id, downloadUrl); 'monkey' and 'keyboard' are not words of that kind."""

    def search(self, name) -> bool:
        name = str(name)
        low = name.lower()
        if any(x in low for x in _SECRET_SUBSTR) or low.endswith(_SECRET_RUNON):
            return True
        return any(w.lower() in _SECRET_WORDS for w in _WORD.findall(name))


SECRET_KEY = _SecretKey()

PAGED_HINT = "Cut short. Fetch the next page with pageNumber (a smaller pageSize also helps)."


def _scheduled_rule(flag):
    def check(body):
        applies = body.get("appliesTo")
        if not isinstance(body.get(flag), bool):
            return f"{flag} must be true or false"
        if body[flag] and applies:
            return f"appliesTo must be empty when {flag} is true"
        if not body[flag] and not applies:
            return f"appliesTo needs at least one entry when {flag} is false"
        return None

    return check


def _scheduled_insert(body):
    if body.get("scheduledType") == 1 and not body.get("scheduledTypePayload"):
        return "scheduledTypePayload (the target ThreatLocker version id) is required for scheduledType 1"
    if body.get("batchAmount") not in (25, 50, 100, 250, 500):
        return "batchAmount must be one of 25, 50, 100, 250, 500"
    return None


def _w(desc, req_body=(), req_params=(), check=None, status="ready", create=False):
    return {"create": create, "status": status, "desc": desc, "req_body": tuple(req_body), "req_params": tuple(req_params), "check": check}


def _no(status, why):
    return {"create": False, "status": status, "desc": why, "req_body": (), "req_params": (), "check": None}


UNDO_PORTAL = "ThreatLocker does not undo it through this API; reverse it in the portal."
REVIEW = {
    # ---- approvals
    "ApprovalRequest/ApprovalRequestTemporaryPermitApplication": _w(
        "Approve an approval request with a temporary permit: creates a policy that lets the file run until expirationMinutes "
        "(and elevation for elevationMinutes) pass. The policy ends by itself; the approval itself cannot be reopened here.",
        ["approvalRequestId"]),
    "ApprovalRequest/ApprovalRequestPermitApplication": _w(
        "Approve a permit-application approval request: adds the file to an application and creates a permanent permit policy. "
        "Not undone by this API: remove the policy or the application entry in the portal.",
        ["approvalRequest"]),
    "ApprovalRequest/ApprovalRequestAutoPermitApplication": _w(
        "Approve a permit-application approval request and let ThreatLocker build the policy automatically: adds a permanent "
        "permit policy. Not undone by this API: remove the policy in the portal.",
        ["approvalRequest"]),
    "ApprovalRequest/ApprovalRequestPermitStorageApproval": _w(
        "Approve a storage (USB / network share) approval request: creates or extends a storage policy that allows the device. "
        "Not undone by this API: remove the policy in the portal.",
        ["approvalRequest"]),
    "ApprovalRequest/ApprovalRequestUpdateForTakeOwnership": _w(
        "Take ownership of an approval request: sets the calling user as its assignee. Another admin can take it over again.",
        ["approvalRequestId"]),
    # ---- computers
    "Computer/ComputerUpdateForEdit": _w(
        "Edit a computer: name, group, proxy settings, aliases and options. Fields sent replace the stored values and the old "
        "values are not kept; edit them back to restore.", ["computerId"]),
    "Computer/ComputerUpdateBaselineRescan": _w(
        "Start a baseline rescan on the listed computers (optionally with learning enabled). The scan runs on the agent and "
        "cannot be cancelled here.", ["computerDetailDtos"]),
    "Computer/ComputerUpdateShouldRestartByIds": _w(
        "Restart the ThreatLocker service on the listed computers (body is a list of {computerId, organizationId, computerName}). "
        "The restart cannot be cancelled.", check=lambda b: None if isinstance(b, list) and b else "body must be a non-empty list"),
    "Computer/ComputerMoveToOtherOrganization": _w(
        "Move computers to another organization / computer group. They then follow that organization's policies. "
        "Can be moved back, but policies, maintenance modes and keys of the old organization do not follow.",
        ["computerDetailDtos", "targetOrganizationId"]),
    "Computer/ComputerEnableProtection": _w(
        "Switch protection back on (secure mode) for the listed computers, ending any maintenance mode on them. "
        "Reversible with the disable-protection tool.", ["computerDetailDtos"]),
    "Computer/ComputerDisableProtection": _w(
        "Lower protection on the listed computers by putting them in a maintenance mode (monitor only, learning or tamper "
        "protection disabled) from startDate to endDate. Reduces security. Ends at endDate, or earlier with enable protection.",
        ["computerDetailDtos", "maintenanceModeType"]),
    "Computer/ComputerUpdateMaintenanceMode": _w(
        "Turn specific maintenance modes on or off for one computer (ids in the body description). Reduces security when a mode "
        "is turned on. Reverse by sending the opposite setting or ending the mode.", ["computerDetailDto"]),
    "Computer/ComputerUpdateToFinishMaintenanceMode": _w(
        "End the current maintenance mode of one computer now; protection returns to normal. Starting a new mode again "
        "is a separate change.", ["computerId", "maintenanceTypeId"]),
    "Computer/ComputerUpdateChannel": _w(
        "Set the agent update channel of the listed computers (0 manual, 1 pre-release, 2 regular, 3 expedited, 4 slow and steady). "
        "Reversible by setting the channel again; agents that already updated stay updated.",
        ["computerDetailDtos", "updateChannel"]),
    # ---- maintenance schedule
    "MaintenanceMode/MaintenanceModeInsert": _w(
        "Add a maintenance window (lowered protection) for a computer, group or the whole organization between startDateTime and "
        "endDateTime. Reduces security. End it early with the end-schedule tool.", ["maintenanceTypeId"], create=True),
    "MaintenanceMode/MaintenanceModeEndById": _w(
        "End a maintenance schedule early. Protection returns to normal; the schedule cannot be reopened, add a new one instead.",
        ["maintenanceModeId"]),
    "MaintenanceMode/MaintenanceModeUpdateEndDateTimeForSpecificDate": _w(
        "Change the end of a computer's maintenance mode to maintenanceEndDate. A later date lowers protection for longer; "
        "set the old date to restore.", ["computerId", "maintenanceModeId", "maintenanceEndDate"]),
    # ---- ringfence
    "RingfencePolicy/ConvertLegacyRingfencePolicy/{applicationId}": _w(
        "Convert the legacy ringfence policy of an application to the current format (a GET that changes data; sent once). "
        "Not undone by this API."),
    # ---- saved searches
    "SaveSearch/SaveSearchInsert": _w(
        "Create a saved search. Remove it with the delete tool.", ["searchName", "searchData"], create=True),
    "SaveSearch/SaveSearchTQLInsert": _w(
        "Create a saved TQL search. Remove it with the TQL delete tool.", ["searchName", "searchData"], create=True),
    "SaveSearch/SaveSearchDeleteById": _w(
        "Delete a saved search. Permanent: there is no restore; create it again to get it back.", req_params=["save_search_id"]),
    "SaveSearch/SaveSearchTQLDeleteById": _w(
        "Delete a saved TQL search. Permanent: there is no restore; create it again to get it back.", req_params=["save_search_id"]),
    # ---- scheduled agent actions
    "ScheduledAgentAction": _w(
        "Schedule an agent version update for the computers in appliesTo, in batches inside a daily time window from startDate. "
        "Agents update when it runs. Cancel with the abort tool before it starts.",
        ["scheduledType", "appliesTo", "batchAmount", "startDate", "windowStartTime", "windowEndTime"], check=_scheduled_insert, create=True),
    "ScheduledAgentAction/Abort": _w(
        "Abort scheduled agent actions: those in appliesTo, or all of scheduledId when abortAll is true. Aborted actions cannot "
        "be resumed; schedule them again.", ["scheduledId", "abortAll"], check=_scheduled_rule("abortAll")),
    "ScheduledAgentAction/Update": _w(
        "Run scheduled agent actions now: sets their schedule to the current UTC time, those in appliesTo or all of scheduledId "
        "when applyAll is true. Agents update immediately and this cannot be stopped.", ["scheduledId", "applyAll"],
        check=_scheduled_rule("applyAll")),
    # ---- tags, uploads
    "Tag/TagUpdate": _w(
        "Update a tag (name, active flag, items). The item lists sent replace the stored ones and the old values are not kept; "
        "send them again to restore. Policies using the tag change behavior at once.", ["tagId"]),
    "UploadRequest/UploadRequestInsert": _w(
        "Ask the agent on a computer to upload a file (by hash or path) to ThreatLocker. The request stays until it is served.",
        ["computerId"], create=True),
    # ---- restricted reads
    "ActionLog/ActionLogGetPolicyConditionsForPermitApplication": _w(
        "Read the policy conditions ThreatLocker would suggest for permitting an application (a POST that changes nothing)."),
    "ActionLog/ActionLogGetSearchString": _w(
        "Build the saved-search string for an audit filter (a POST that changes nothing)."),
    "ApprovalRequest/ApprovalRequestGetStorageApprovalById": _w(
        "Read a storage approval request.", req_params=["approval_request_id"]),
    "OnlineDevices/OnlineDevicesGetByParameters": _w("List online devices with their network details."),
    "SystemAudit/SystemAuditGetForHealthCenter": _w(
        "Read login-attempt audit records (user emails, IP addresses, locations)."),
    "SystemAudit/SystemAuditGetLoginAttemptFiltersForHealthCenter": _w(
        "List the user emails and IP addresses seen in login attempts."),
    "SystemAudit/SystemAuditGetByParameters": _w(
        "Read system audit records (who did what in the portal, with emails and IP addresses)."),
    "UploadRequest/UploadRequestGet": _w("Read an upload request (a POST that changes nothing)."),
    # ---- returns a secret in clear text (served as restricted reads / high risk, see REVEALS)
    "ActionLog/ActionLogGetFileDownloadDetailsById": _w(
        "Read the download details of a file seen in the audit log, including its download link.", req_params=["e_action_log_id"]),
    "ApprovalRequest/ApprovalRequestGetFileDownloadDetailsById": _w(
        "Read the download details of the file of an approval request, including its download link.",
        req_params=["approval_request_id"]),
    "ComputerGroup/ComputerGroupGetForDownload": _w(
        "List the installers of a computer group, with their download links. The install key is the group's own key and is sent as a query value.",
        req_params=["install_key"]),
    "Organization/OrganizationUpdateAuthKeyById": _w(
        "Generate a new organization auth key and return it. The old key stops working at once and cannot be restored; every agent "
        "or integration using it must be updated.", create=True),
    "Computer/ComputerGetDownload": _w(
        "Get the agent installer download for a computer group (a POST that changes nothing): the installer details, which "
        "carry the download link and the install key. Body: platform (X86, X64 or empty), apiKey, brand, groupName, fileType, isUpdate.",
        ["groupName", "fileType"]),
    "Computer/ComputerSignedScriptDownload": _w(
        "Download the signed login script text; it embeds the organization's install key. The text is cut at 2000 characters."),
    "Computer/ComputerUnSignedScriptDownload": _w(
        "Download the unsigned login script text; it embeds the organization's install key. The text is cut at 2000 characters."),
    "Computer/ComputerSamplePathDownload": _w(
        "Download the sample batch file text for an install key (authKey is a query value); the text embeds that key. "
        "The text is cut at 2000 characters.", req_params=["auth_key"]),
    # ---- content not documented: served with the usual scrubbing
    "ActionLog/ActionLogGetTestingEnvironmentDetailsById": _w(
        "Read the VDI test-environment details of a file (the response layout is not documented by the vendor).", ["approvalRequestId"]),
    "VDIHyperV/VDIHyperVGetTestingEnvironmentDetails": _w(
        "Read the VDI test-environment details of a file (the response layout is not documented by the vendor).", ["approvalRequestId"]),
    "Report/ReportGetDynamicData": _w(
        "Run a report by id and return its data (a POST that changes nothing). What comes back depends on the report and is not "
        "documented by the vendor.", ["reportId"]),
    # ---- bare boolean bodies: the tool takes `value` and sends it as the whole body
    "Computer/ComputerUpdateShouldRestartByOrganization": _w(
        "Restart the ThreatLocker agent on every computer of the organization when value is true. The restart cannot be cancelled. "
        "Send value=false for no change."),
    "Computer/ComputerRemoveDuplicate": _w(
        "Delete duplicate computer records of the organization when value is true. Deleted records cannot be restored (the agents "
        "register again by themselves)."),
    # ---- not served
    "ActionLog/ActionLogGetAllForFileHistory": _no("gone", "Superseded: the V2 read is already generated."),
    "ActionLog/ActionLogGetById": _no("gone", "Superseded: the V2 read is already generated."),
    "Organization/OrganizationGetAuthKeyById": _no("duplicate", "threatlocker_organizations_get_auth_key"),
    "ApprovalRequest/ApprovalRequestGetByParameters": _no("duplicate", "threatlocker_approvals_list"),
    "ApprovalRequest/ApprovalRequestUpdateForReject": _no("duplicate", "threatlocker_approvals_reject / _ignore"),
    "ApprovalRequest/ApprovalRequestAuthorizeForPermitById": _no("duplicate", "threatlocker_approvals_approve"),
    "RingfencePolicy/OptIn": _no("duplicate", "threatlocker_ringfence_opt_in"),
}

REVEALS = frozenset((
    "ActionLog/ActionLogGetFileDownloadDetailsById", "ApprovalRequest/ApprovalRequestGetFileDownloadDetailsById",
    "ComputerGroup/ComputerGroupGetForDownload", "Organization/OrganizationUpdateAuthKeyById",
    "Computer/ComputerGetDownload", "Computer/ComputerSignedScriptDownload", "Computer/ComputerUnSignedScriptDownload",
    "Computer/ComputerSamplePathDownload"))
BOOL_BODY = frozenset(("Computer/ComputerUpdateShouldRestartByOrganization", "Computer/ComputerRemoveDuplicate"))

_CAMEL = re.compile(r"(?<!^)(?=[A-Z])")


def apply(ops) -> None:
    """Fold the review into the generated operations (in place); anything not reviewed is marked so."""
    for op in ops:
        op["status"] = "ready" if op["cls"] == "read" else "unreviewed"
        key = op["path"][len("/portalapi/"):]
        rev = REVIEW.get(key)
        if rev is None:
            continue
        op["status"] = rev["status"]
        op["review"] = rev
        if rev["status"] != "ready":
            continue
        op["summary"] = ("Returns a password / secret in plain text. " if key in REVEALS else "") + rev["desc"]
        op["g"] = True  # the client sees the op (create, bare-boolean body) and the guard checks the review
        if key in BOOL_BODY:
            op["bool_body"] = True
            op["params"] = [*op["params"], {"py": "value", "wire": "value", "loc": "body", "req": True, "type": "boolean", "item": None,
                                              "enum": None, "csv": False, "desc": "The whole request body (true or false)", "local": True}]
            op["body"] = None
        for p in op["params"]:
            if p["py"] in rev["req_params"]:
                p["req"] = True
        if rev["req_body"] or rev["check"]:
            op["body"] = {**op["body"], "req": True}


def _body_problem(review, body):
    """What is wrong with the request body for a reviewed operation, or None."""
    need = review["req_body"]
    if need:
        if not isinstance(body, dict):
            return "body must be a JSON object with: " + ", ".join(need)
        absent = [k for k in need if body.get(k) in (None, "", [])]
        if absent:
            return "body needs: " + ", ".join(absent)
    check = review["check"]
    if check and body is not None:
        return check(body)
    if check and body is None:
        return "body is required"
    return None


# Operations the generator left out (downloads); built here so they go through the same review. ComputerGetDownloadStream
# (a binary installer stream) is not made: a tool cannot carry it, ComputerGetDownload returns the details and link.
def _param(py, wire, loc, desc, req=False):
    return {"py": py, "wire": wire, "loc": loc, "req": req, "type": "string", "item": None, "enum": None, "csv": False, "desc": desc}


def extra_ops(template):
    headers = [p for p in template["params"] if p["loc"] == "header"]
    q = lambda *ps: [_param(*x) for x in ps] + [dict(h) for h in headers]  # noqa: E731
    json_body = {"kind": "json", "req": False, "ct": "application/json",
                 "desc": "JSON object with fields: platform (X86, X64 or empty), apiKey, brand, groupName*, fileType*, isUpdate (* = needed)"}
    spec = [
        ("threatlocker_post_portalapi_computer_computer_get_download", "POST", "Computer/ComputerGetDownload", "Computer Get Download", [], json_body),
        ("threatlocker_get_portalapi_computer_computer_signed_script_download", "GET", "Computer/ComputerSignedScriptDownload",
         "Download Login Script", [("brand", "brand", "query", "Brand name")], None),
        ("threatlocker_get_portalapi_computer_computer_unsigned_script_download", "GET", "Computer/ComputerUnSignedScriptDownload",
         "Download Unsigned Login Script", [("brand", "brand", "query", "Brand name")], None),
        ("threatlocker_get_portalapi_computer_computer_sample_path_download", "GET", "Computer/ComputerSamplePathDownload",
         "Download Sample Batch File", [("brand", "brand", "query", "Brand name"), ("auth_key", "authKey", "query", "Install key to embed")], None),
    ]
    return [{"name": n, "method": m, "path": "/portalapi/" + k, "cls": "restricted_read", "summary": sm, "params": q(*ps), "body": b, "oid": ""}
            for n, m, k, sm, ps, b in spec]
