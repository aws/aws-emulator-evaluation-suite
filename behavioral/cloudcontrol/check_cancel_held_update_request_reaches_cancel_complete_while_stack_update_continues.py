"""cancel-held-update-request-reaches-cancel-complete-while-stack-update-continues."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-held-update-request-reaches-cancel-complete-while-stack-update-continues"
GROUP = "lifecycle"
SERVICES = ["cloudcontrol", "cloudformation"]

STACK_TYPE = "AWS::CloudFormation::Stack"
FINISHED = {"SUCCESS", "FAILED", "CANCEL_COMPLETE"}
UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
STACK_SETTLED = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}

# A handle needs no signal, so the first template settles at once.
BASE_TEMPLATE = {"Resources": {"Handle": {"Type": "AWS::CloudFormation::WaitConditionHandle"}}}
# The added WaitCondition holds the stack update until this check signals it.
HELD_TEMPLATE = {
    "Resources": {
        "Handle": {"Type": "AWS::CloudFormation::WaitConditionHandle"},
        "Hold": {
            "Type": "AWS::CloudFormation::WaitCondition",
            "CreationPolicy": {"ResourceSignal": {"Count": 1, "Timeout": "PT15M"}},
        },
    }
}


def _wait_for(read, done, *, budget_s, pause_s, what):
    """Call read() until done(value) holds and return the value; raise when the budget runs out."""
    deadline = time.monotonic() + budget_s
    seen = None
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s}s; last read {seen!r}")
        time.sleep(pause_s)


def _request(cc, token):
    return cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]


def _hold_status(cfn, stack_id):
    """The Hold resource's status in the stack, or None while CloudFormation has not added it."""
    try:
        detail = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Hold")
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return None
        raise
    return detail["StackResourceDetail"]["ResourceStatus"]


def _stack_status(cfn, stack_ref):
    return cfn.describe_stacks(StackName=stack_ref)["Stacks"][0]["StackStatus"]


def _signal_hold(cfn, stack_id):
    cfn.signal_resource(
        StackName=stack_id, LogicalResourceId="Hold", UniqueId="release-1", Status="SUCCESS"
    )


def _remove_stack(cfn, stack_name):
    """Release a still-held update, let the stack settle, delete it and wait for DELETE_COMPLETE."""
    try:
        stack = cfn.describe_stacks(StackName=stack_name)["Stacks"][0]
    except ClientError as exc:
        error = exc.response["Error"]
        if error["Code"] == "ValidationError" and error.get("Message") == (
            f"Stack with id {stack_name} does not exist"
        ):
            return
        raise
    stack_id = stack["StackId"]
    if _hold_status(cfn, stack_id) == "CREATE_IN_PROGRESS":
        _signal_hold(cfn, stack_id)
    _wait_for(
        lambda: _stack_status(cfn, stack_id), lambda s: s in STACK_SETTLED,
        budget_s=300, pause_s=2.0, what=f"stack {stack_name} settling before its delete",
    )
    cfn.delete_stack(StackName=stack_id)
    final = _wait_for(
        lambda: _stack_status(cfn, stack_id), lambda s: s in ("DELETE_COMPLETE", "DELETE_FAILED"),
        budget_s=300, pause_s=2.0, what=f"stack {stack_name} deleting",
    )
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack {stack_name} ended {final!r}, expected DELETE_COMPLETE")


def _listed_cancelled_update(cc, token):
    """The UPDATE/CANCEL_COMPLETE summary ListResourceRequests carries for token, or None."""
    kwargs = {
        "ResourceRequestStatusFilter": {
            "Operations": ["UPDATE"], "OperationStatuses": ["CANCEL_COMPLETE"],
        },
        "MaxResults": 100,
    }
    for _ in range(40):
        page = cc.list_resource_requests(**kwargs)
        for summary in page["ResourceRequestStatusSummaries"]:
            if summary["RequestToken"] == token:
                return summary
        if not page.get("NextToken"):
            return None
        kwargs["NextToken"] = page["NextToken"]
    raise AssertionError("ListResourceRequests kept returning a NextToken after 40 pages")


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The RequestToken an UpdateResource returns cancels that in-flight update: it ends CANCEL_COMPLETE
    as an UPDATE, stays so after the stack update it started completes downstream, and is listed.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/resource-operations-manage-requests.html
    """
    cc = ctx.client("cloudcontrol")
    cfn = ctx.client("cloudformation")
    stack_name = ctx.unique_name("sim2real-behav-ccupd-")

    created = cc.create_resource(
        TypeName=STACK_TYPE,
        DesiredState=json.dumps({
            "StackName": stack_name,
            "TemplateBody": json.dumps(BASE_TEMPLATE),
            "Tags": [{"Key": "sim2real", "Value": CHECK}],
        }),
    )
    ctx.on_cleanup(lambda name=stack_name: _remove_stack(cfn, name))
    create_token = created["ProgressEvent"]["RequestToken"]
    assert re.fullmatch(UUID, create_token), (
        f"CreateResource returned RequestToken {create_token!r}, not a UUID"
    )
    create_done = _wait_for(
        lambda: _request(cc, create_token), lambda e: e["OperationStatus"] in FINISHED,
        budget_s=300, pause_s=2.0, what="the stack create request finishing",
    )
    assert create_done["OperationStatus"] == "SUCCESS", (
        f"the base stack create ended {create_done['OperationStatus']!r} "
        f"({create_done.get('ErrorCode')!r}), expected SUCCESS"
    )
    stack_id = create_done["Identifier"]
    account = ctx.client("sts").get_caller_identity()["Account"]
    stack_arn = (
        rf"arn:aws:cloudformation:{re.escape(ctx.region)}:{account}:stack/"
        rf"{re.escape(stack_name)}/{UUID}"
    )
    assert re.fullmatch(stack_arn, stack_id), (
        f"the created stack's primary identifier {stack_id!r} is not the ARN of stack {stack_name}"
    )

    patch = [{"op": "replace", "path": "/TemplateBody", "value": json.dumps(HELD_TEMPLATE)}]
    started = cc.update_resource(
        TypeName=STACK_TYPE, Identifier=stack_id, PatchDocument=json.dumps(patch)
    )["ProgressEvent"]
    token = started["RequestToken"]
    assert re.fullmatch(UUID, token), f"UpdateResource returned RequestToken {token!r}, not a UUID"
    assert started["Operation"] == "UPDATE", (
        f"UpdateResource returned Operation {started['Operation']!r}, expected 'UPDATE'"
    )
    assert started["OperationStatus"] in ("PENDING", "IN_PROGRESS"), (
        f"UpdateResource returned OperationStatus {started['OperationStatus']!r} for a held update"
    )
    assert token != create_token, "the update was handed the create request's RequestToken"

    _wait_for(
        lambda: _hold_status(cfn, stack_id), lambda s: s == "CREATE_IN_PROGRESS",
        budget_s=240, pause_s=2.0, what="the stack update waiting on its Hold signal",
    )
    held = _request(cc, token)
    assert held["OperationStatus"] == "IN_PROGRESS", (
        f"the update request reads {held['OperationStatus']!r} while its stack update is held, "
        f"expected IN_PROGRESS"
    )

    cancel = cc.cancel_resource_request(RequestToken=token)["ProgressEvent"]
    assert cancel["RequestToken"] == token, "CancelResourceRequest answered for another RequestToken"
    assert cancel["Operation"] == "UPDATE", (
        f"CancelResourceRequest reports Operation {cancel['Operation']!r}, expected 'UPDATE'"
    )
    assert cancel["OperationStatus"] in ("CANCEL_IN_PROGRESS", "CANCEL_COMPLETE"), (
        f"CancelResourceRequest reports {cancel['OperationStatus']!r} for an IN_PROGRESS update"
    )
    ended = _wait_for(
        lambda: _request(cc, token), lambda e: e["OperationStatus"] in FINISHED,
        budget_s=180, pause_s=2.0, what="the cancelled update request finishing",
    )
    assert ended["OperationStatus"] == "CANCEL_COMPLETE", (
        f"the cancelled update request ended {ended['OperationStatus']!r}, expected CANCEL_COMPLETE"
    )
    assert ended["Operation"] == "UPDATE", (
        f"the cancelled request reports Operation {ended['Operation']!r}, expected 'UPDATE'"
    )
    assert ended["Identifier"] == stack_id, "the cancelled request names another resource"

    listed = _wait_for(
        lambda: _listed_cancelled_update(cc, token), lambda s: s is not None,
        budget_s=60, pause_s=2.0, what="ListResourceRequests listing the cancelled update",
    )
    assert (listed["TypeName"], listed["Operation"], listed["OperationStatus"]) == (
        STACK_TYPE, "UPDATE", "CANCEL_COMPLETE"
    ), f"the listed summary reads {listed!r}"
    assert listed["Identifier"] == stack_id, "the listed summary names another resource"

    # Cancelling stops Cloud Control's handler calls only; the stack update already started goes on.
    _signal_hold(cfn, stack_id)
    settled = _wait_for(
        lambda: _stack_status(cfn, stack_id), lambda s: s in STACK_SETTLED,
        budget_s=300, pause_s=2.0, what="the released stack update settling",
    )
    assert settled == "UPDATE_COMPLETE", (
        f"the stack update the cancelled request started ended {settled!r}, expected UPDATE_COMPLETE"
    )
    assert _hold_status(cfn, stack_id) == "CREATE_COMPLETE", (
        "the Hold resource the update added is not CREATE_COMPLETE once the stack update completed"
    )
    after = _request(cc, token)
    assert after["OperationStatus"] == "CANCEL_COMPLETE", (
        f"after the downstream update completed the request reads {after['OperationStatus']!r}, "
        f"expected it to stay CANCEL_COMPLETE"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
