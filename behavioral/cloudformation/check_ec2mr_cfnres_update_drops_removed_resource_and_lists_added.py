"""ec2mr-cfnres-update-drops-removed-resource-and-lists-added."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "ec2mr-cfnres-update-drops-removed-resource-and-lists-added"
GROUP = "state-machine"
SERVICES = ["cloudformation"]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """After an update, the removed resource leaves the resource list (singular read ValidationError,
    plural read empty, physical id unowned), the added one is CREATE_COMPLETE, the untouched one keeps
    its status, timestamp and physical id, and the removal shows DELETE_COMPLETE in the stack events.
    """
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-behav-cfnres-upd-")
    v1 = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Keep": {"Type": "AWS::SSM::Parameter",
                     "Properties": {"Type": "String", "Value": "keep"}},
            "Drop": {"Type": "AWS::SSM::Parameter",
                     "Properties": {"Type": "String", "Value": "drop"}},
        },
    }
    v2 = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Keep": {"Type": "AWS::SSM::Parameter",
                     "Properties": {"Type": "String", "Value": "keep"}},
            "Added": {"Type": "AWS::SQS::Queue", "Properties": {}},
        },
    }
    cfn.create_stack(StackName=stack, TemplateBody=json.dumps(v1))
    ctx.on_cleanup(lambda: cfn.delete_stack(StackName=stack))
    status = _await_terminal(cfn, stack)
    assert status == "CREATE_COMPLETE", f"stack {stack!r} reached {status!r}, not CREATE_COMPLETE"

    before = {s["LogicalResourceId"]: s for s in _summaries(cfn, stack)}
    assert sorted(before) == ["Drop", "Keep"], f"before the update the stack lists {sorted(before)!r}"
    keep_stamp = before["Keep"]["LastUpdatedTimestamp"]
    dropped_pid = before["Drop"]["PhysicalResourceId"]

    cfn.update_stack(StackName=stack, TemplateBody=json.dumps(v2))
    updated = _await_terminal(cfn, stack)
    assert updated == "UPDATE_COMPLETE", (
        f"the update reached {updated!r}, not UPDATE_COMPLETE — read the stack events for the "
        f"resource that failed"
    )

    after = {s["LogicalResourceId"]: s for s in _summaries(cfn, stack)}
    assert sorted(after) == ["Added", "Keep"], (
        f"after the update the stack lists {sorted(after)!r}; 'Drop' must be gone and 'Added' present"
    )
    assert after["Added"]["ResourceStatus"] == "CREATE_COMPLETE", (
        f"the resource added by an UPDATE reports {after['Added']['ResourceStatus']!r}; real AWS "
        f"reports CREATE_COMPLETE — the status is the RESOURCE's transition, not the stack's"
    )
    assert after["Added"]["ResourceType"] == "AWS::SQS::Queue", (
        f"'Added' has type {after['Added']['ResourceType']!r}"
    )
    assert after["Keep"]["ResourceStatus"] == "CREATE_COMPLETE", (
        f"the untouched resource reports {after['Keep']['ResourceStatus']!r}; an unchanged resource "
        f"does not transition during an update"
    )
    assert after["Keep"]["LastUpdatedTimestamp"] == keep_stamp, (
        f"the untouched resource's timestamp moved from {keep_stamp!r} to "
        f"{after['Keep']['LastUpdatedTimestamp']!r} — an emulator that restamps every row on update "
        f"has erased which resources the update actually touched"
    )
    assert after["Keep"]["PhysicalResourceId"] == before["Keep"]["PhysicalResourceId"], (
        f"the untouched resource was replaced: {before['Keep']['PhysicalResourceId']!r} -> "
        f"{after['Keep']['PhysicalResourceId']!r}"
    )

    code, message = _error(
        lambda: cfn.describe_stack_resource(StackName=stack, LogicalResourceId="Drop"))
    assert code == "ValidationError", (
        f"the singular read of the removed 'Drop' raised {code!r}; real AWS raises ValidationError"
    )
    assert message == f"Resource Drop does not exist for stack {stack}", (
        f"the singular read of the removed 'Drop' answered {message!r}"
    )
    assert cfn.describe_stack_resources(
        StackName=stack, LogicalResourceId="Drop")["StackResources"] == [], (
        "the plural read filtered to the removed resource must be an empty 200"
    )
    orphan_code, orphan_message = _error(
        lambda: cfn.describe_stack_resources(PhysicalResourceId=dropped_pid))
    assert orphan_code == "ValidationError", (
        f"the removed resource's PhysicalResourceId {dropped_pid!r} still reverse-resolves to a "
        f"stack ({orphan_code!r}); an update that removed it must have released it"
    )
    assert orphan_message == f"Stack for {dropped_pid} does not exist", (
        f"the reverse lookup of the removed resource's physical id answered {orphan_message!r}"
    )

    # The removal is only still observable in the stack events.
    events = [e for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack)
              for e in page["StackEvents"] if e.get("LogicalResourceId") == "Drop"]
    statuses = {e["ResourceStatus"] for e in events}
    assert "DELETE_COMPLETE" in statuses, (
        f"the events for the removed resource report {sorted(statuses)!r}; real AWS records its "
        f"DELETE_COMPLETE, and without it the removal is unauditable"
    )


def _summaries(cfn, stack: str) -> list[dict]:
    out: list[dict] = []
    for page in cfn.get_paginator("list_stack_resources").paginate(StackName=stack):
        out.extend(page["StackResourceSummaries"])
    return out


def _error(fn) -> tuple[str, str]:
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call SUCCEEDED and returned {result!r}; real AWS rejects it")


def _await_terminal(cfn, stack: str, timeout_s: float = 240.0) -> str:
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        try:
            last = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if "does not exist" in str(exc):
                return "GONE"
            raise
        if "IN_PROGRESS" not in last:
            return last
        time.sleep(3.0)
    raise AssertionError(f"stack {stack!r} never reached a terminal state within {timeout_s}s; "
                         f"last status was {last!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
