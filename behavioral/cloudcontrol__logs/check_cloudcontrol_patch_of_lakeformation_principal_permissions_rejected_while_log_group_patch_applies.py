"""cloudcontrol-patch-of-lakeformation-principal-permissions-rejected-while-log-group-patch-applies."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloudcontrol-patch-of-lakeformation-principal-permissions-rejected-while-log-group-patch-applies"
GROUP = "cloudcontrol"
SERVICES = ["cloudcontrol", "logs"]

_GRANTS = "AWS::LakeFormation::PrincipalPermissions"
_GROUP_TYPE = "AWS::Logs::LogGroup"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error_of(call) -> tuple:
    """``(code, message)`` of the refusal; a call AWS answers instead raises."""
    try:
        answered = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but answered {answered!r}")


def _await_request(cc, token: str, budget_s: float = 150.0) -> dict:
    """Poll a Cloud Control request until it leaves PENDING / IN_PROGRESS; return its event."""
    stop = time.monotonic() + budget_s
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] not in ("PENDING", "IN_PROGRESS"):
            return event
        if time.monotonic() > stop:
            raise AssertionError(f"Cloud Control request stuck at {event!r} after {budget_s}s")
        time.sleep(2)


def _retention(logs, name: str):
    """retentionInDays Logs reports for exactly ``name`` (None when unset)."""
    rows = [g for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=name)
            for g in page["logGroups"] if g["logGroupName"] == name]
    assert len(rows) == 1, f"Logs lists {len(rows)} groups named {name!r}"
    return rows[0].get("retentionInDays")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateResource answers UnsupportedActionException for AWS::LakeFormation::PrincipalPermissions,
    a type with no update handler, while the same JSON patch on a log group is applied and seen by
    CloudWatch Logs.
    """
    cc = ctx.client("cloudcontrol")
    logs = ctx.client("logs")

    name = ctx.unique_name("sim2real-xsvc-lfpp-")
    logs.create_log_group(logGroupName=name, tags={"sim2real": name})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=name),
                             "ResourceNotFoundException"))
    assert _retention(logs, name) is None, "a new log group already carries a retention"

    patch = json.dumps([{"op": "add", "path": "/RetentionInDays", "value": 3}])

    # Positive control: the identical patch shape on a type with an update handler is applied.
    applied = _await_request(cc, cc.update_resource(
        TypeName=_GROUP_TYPE, Identifier=name, PatchDocument=patch)["ProgressEvent"]["RequestToken"])
    assert (applied["OperationStatus"], applied.get("Identifier")) == ("SUCCESS", name), (
        f"the log group patch ended {applied!r}")
    assert _retention(logs, name) == 3, "CloudWatch Logs does not show the patched retention"

    identifier = f"{ctx.account}|{name}"
    refused = _error_of(lambda: cc.update_resource(
        TypeName=_GRANTS, Identifier=identifier, PatchDocument=patch))
    expected = ("UnsupportedActionException",
                f"Resource type {_GRANTS} does not support UPDATE action")
    assert refused == expected, f"expected {expected!r}, the patch was answered {refused!r}"

    # The refusal opened no request: the listing holds the applied update but none for the refused type.
    summaries = [s for page in cc.get_paginator("list_resource_requests").paginate(
        ResourceRequestStatusFilter={"Operations": ["UPDATE"]})
        for s in page["ResourceRequestStatusSummaries"]]
    own = [(s.get("TypeName"), s.get("Operation"), s.get("OperationStatus"))
           for s in summaries if s.get("RequestToken") == applied["RequestToken"]]
    assert own == [(_GROUP_TYPE, "UPDATE", "SUCCESS")], (
        f"the UPDATE listing shows the applied log group request as {own!r}")
    listed = [s for s in summaries if s.get("TypeName") == _GRANTS]
    assert listed == [], f"Cloud Control lists requests for the refused type: {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
