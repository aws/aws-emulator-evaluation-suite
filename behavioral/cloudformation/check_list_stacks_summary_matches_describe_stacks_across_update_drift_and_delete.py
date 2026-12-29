"""list-stacks-summary-matches-describe-stacks-across-update-drift-and-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-stacks-summary-matches-describe-stacks-across-update-drift-and-delete"
GROUP = "stack-listing"
SERVICES = ["cloudformation"]

# Members a StackSummary shares with a Stack; each must agree, present or absent alike.
_SHARED = (
    "StackId", "StackName", "CreationTime", "LastUpdatedTime", "DeletionTime", "StackStatus",
    "StackStatusReason", "ParentId", "RootId", "DriftInformation", "LastOperations",
)
_SETTLED = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}


def _body(description: str, handles: int) -> str:
    resources = {f"Marker{i}": {"Type": "AWS::CloudFormation::WaitConditionHandle"}
                 for i in range(handles)}
    return json.dumps({"Description": description, "Resources": resources})


def _settle(ctx, cf, stack_id: str) -> dict:
    """Describe the stack by id until its status is terminal; raise at the deadline."""
    left = ctx.time_left()
    left = 600.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(420.0, left - 120.0))
    while True:
        stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
        if stack["StackStatus"] in _SETTLED:
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} at the deadline")
        time.sleep(2)


def _summary(ctx, cf, stack_id: str, status: str):
    """The ListStacks summary carrying stack_id under a one-status filter, or None."""
    token = None
    while (ctx.time_left() or 900.0) > 60:
        req = {"StackStatusFilter": [status]}
        if token:
            req["NextToken"] = token
        page = cf.list_stacks(**req)
        for item in page["StackSummaries"]:
            if item["StackId"] == stack_id:
                return item
        token = page.get("NextToken")
        if not token:
            return None
    raise AssertionError("ran out of time paging ListStacks")


def _shared(view: dict) -> dict:
    out = {k: view[k] for k in _SHARED if k in view}
    if "DriftInformation" in out:
        out["DriftInformation"] = {k: v for k, v in out["DriftInformation"].items()
                                   if k in ("StackDriftStatus", "LastCheckTimestamp")}
    return out


def _agreeing(ctx, cf, stack_id: str, status: str):
    """Poll until the listed summary and DescribeStacks hold the same shared members."""
    deadline = time.monotonic() + 120.0
    while True:
        described = _shared(cf.describe_stacks(StackName=stack_id)["Stacks"][0])
        item = _summary(ctx, cf, stack_id, status)
        listed = _shared(item) if item else None
        if listed == described or time.monotonic() > deadline:
            return listed, described
        time.sleep(2)


def _delete_and_wait(ctx, cf, stack_id: str) -> None:
    try:
        cf.delete_stack(StackName=stack_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ValidationError":
            raise
    status = _settle(ctx, cf, stack_id)["StackStatus"]
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack teardown ended {status!r}")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack's ListStacks summary agrees with DescribeStacks on every shared member, present or
    absent, after create, update, drift detection and delete, so either read can drive a console.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_StackSummary.html
    """
    cf = ctx.client("cloudformation")
    name = ctx.unique_name("sim2real-lsagree-")
    stack_id = cf.create_stack(
        StackName=name, TemplateBody=_body("listing agreement v1", 1),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _delete_and_wait(ctx, cf, sid))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:cloudformation:{re.escape(ctx.region)}:{ctx.account}:stack/"
        rf"{re.escape(name)}/[0-9a-f-]+", stack_id), f"CreateStack returned StackId {stack_id!r}"

    created = _settle(ctx, cf, stack_id)
    assert created["StackStatus"] == "CREATE_COMPLETE", f"create ended {created['StackStatus']!r}"
    listed, described = _agreeing(ctx, cf, stack_id, "CREATE_COMPLETE")
    assert listed is not None, "ListStacks under CREATE_COMPLETE does not list the new stack"
    assert listed == described, f"after create, listed {listed!r} but described {described!r}"
    assert "LastUpdatedTime" not in listed and "DeletionTime" not in listed, (
        f"a never-updated live stack lists {sorted(listed)!r}"
    )

    cf.update_stack(StackName=stack_id, TemplateBody=_body("listing agreement v2", 2))
    updated = _settle(ctx, cf, stack_id)
    assert updated["StackStatus"] == "UPDATE_COMPLETE", f"update ended {updated['StackStatus']!r}"
    listed, described = _agreeing(ctx, cf, stack_id, "UPDATE_COMPLETE")
    assert listed is not None, "ListStacks under UPDATE_COMPLETE does not list the updated stack"
    assert listed == described, f"after update, listed {listed!r} but described {described!r}"
    assert listed.get("LastUpdatedTime") and listed["LastUpdatedTime"] >= listed["CreationTime"], (
        f"an updated stack lists LastUpdatedTime {listed.get('LastUpdatedTime')!r}"
    )

    detection = cf.detect_stack_drift(StackName=stack_id)["StackDriftDetectionId"]
    deadline = time.monotonic() + 180.0
    while True:
        probe = cf.describe_stack_drift_detection_status(StackDriftDetectionId=detection)
        if probe["DetectionStatus"] in ("DETECTION_COMPLETE", "DETECTION_FAILED"):
            break
        assert time.monotonic() < deadline, f"drift detection still {probe['DetectionStatus']!r}"
        time.sleep(2)
    assert probe["DetectionStatus"] == "DETECTION_COMPLETE", (
        f"drift detection ended {probe['DetectionStatus']!r}"
    )
    listed, described = _agreeing(ctx, cf, stack_id, "UPDATE_COMPLETE")
    assert listed == described, f"after drift detection, listed {listed!r} but described {described!r}"
    drift = listed.get("DriftInformation") or {}
    assert drift.get("StackDriftStatus") == "IN_SYNC" and drift.get("LastCheckTimestamp"), (
        f"an untouched stack lists drift {drift!r} after detection"
    )

    _delete_and_wait(ctx, cf, stack_id)
    listed, described = _agreeing(ctx, cf, stack_id, "DELETE_COMPLETE")
    assert listed is not None, "ListStacks under DELETE_COMPLETE does not list the deleted stack"
    assert listed == described, f"after delete, listed {listed!r} but described {described!r}"
    assert listed.get("DeletionTime") and listed["DeletionTime"] >= listed["LastUpdatedTime"], (
        f"a deleted stack lists DeletionTime {listed.get('DeletionTime')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
