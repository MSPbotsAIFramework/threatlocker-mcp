"""Review of the generated tools that change data or read restricted data (not registered yet, see generated.SERVED).

One entry per operation, keyed by the path after /portalapi/. The vendor spec marks no field as required, so
`req_params` / `req_body` are the minimum without which the call cannot mean anything; they are checked here
before anything is sent. `desc` says what changes and whether it can be undone.

status: ready     prepared, still unregistered
        secret    the response carries a key, link or credential in clear text: needs a decision first
        unknown   the content that comes back is not known
        blocked   cannot be called correctly as generated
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
    "Computer/ComputerUpdateShouldRestartByOrganization": _no(
        "blocked", "Restarts the agent on every computer of an organization; the body is a bare boolean the spec does not explain, "
                   "and the generated tool cannot send one."),
    "Computer/ComputerRemoveDuplicate": _no(
        "blocked", "Deletes duplicate computer records, which cannot be restored; the body is a bare boolean the spec does not "
                   "explain, and the generated tool cannot send one."),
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
    # ---- organization key
    "Organization/OrganizationUpdateAuthKeyById": _no(
        "secret", "Generates a new organization auth key and returns it in clear text; the old key stops working and cannot be restored."),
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
    # ---- not prepared
    "ActionLog/ActionLogGetAllForFileHistory": _no("blocked", "No longer in the vendor spec; the V2 read is already generated."),
    "ActionLog/ActionLogGetById": _no("blocked", "No longer in the vendor spec; the V2 read is already generated."),
    "ActionLog/ActionLogGetFileDownloadDetailsById": _no("secret", "Returns a download link for the file."),
    "ApprovalRequest/ApprovalRequestGetFileDownloadDetailsById": _no("secret", "Returns a download link for the file."),
    "ActionLog/ActionLogGetTestingEnvironmentDetailsById": _no("unknown", "VDI test-environment details: content not documented."),
    "VDIHyperV/VDIHyperVGetTestingEnvironmentDetails": _no("unknown", "VDI test-environment details: content not documented."),
    "ComputerGroup/ComputerGroupGetForDownload": _no("secret", "Takes an install key as input and returns installers: the key would be confirmed or leaked."),
    "Report/ReportGetDynamicData": _no("unknown", "Runs any report by id; what comes back is not known."),
    "Organization/OrganizationGetAuthKeyById": _no("duplicate", "threatlocker_organizations_get_auth_key"),
    "ApprovalRequest/ApprovalRequestGetByParameters": _no("duplicate", "threatlocker_approvals_list"),
    "ApprovalRequest/ApprovalRequestUpdateForReject": _no("duplicate", "threatlocker_approvals_reject / _ignore"),
    "ApprovalRequest/ApprovalRequestAuthorizeForPermitById": _no("duplicate", "threatlocker_approvals_approve"),
    "RingfencePolicy/OptIn": _no("duplicate", "threatlocker_ringfence_opt_in"),
}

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
        op["summary"] = rev["desc"]
        for p in op["params"]:
            if p["py"] in rev["req_params"]:
                p["req"] = True
        if rev["req_body"] or rev["check"]:
            op["body"] = {**op["body"], "req": True}
