"""cancel-build-workflow-versioned-policy-arn-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-build-workflow-versioned-policy-arn-rejected"
GROUP = "state-machine"
SERVICES = ["bedrock"]

_RULES_TEXT = (
    b"A library member may borrow at most five books at once. A borrowed book is due "
    b"back within twenty one days. A member with an overdue book may not borrow another."
)
_FINISHED = {"COMPLETED", "FAILED", "CANCELLED"}
_RUNNING = {"SCHEDULED", "PREPROCESSING", "BUILDING", "TESTING"}
_WORKFLOW_ID = r"[a-f0-9]{8}-?[a-f0-9]{4}-?4[a-f0-9]{3}-?[89ab][a-f0-9]{3}-?[a-f0-9]{12}"


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a success is itself a failure."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _drop_policy(bedrock, policy_arn):
    """Force-delete the policy with its workflows, then wait until a read no longer finds it."""
    try:
        bedrock.delete_automated_reasoning_policy(policyArn=policy_arn, force=True)
        deadline = time.monotonic() + 180
        while True:
            bedrock.get_automated_reasoning_policy(policyArn=policy_arn)
            if time.monotonic() > deadline:
                raise AssertionError("policy still readable 180s after its delete")
            time.sleep(2)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _workflow(bedrock, policy_arn, workflow_id):
    return bedrock.get_automated_reasoning_policy_build_workflow(
        policyArn=policy_arn, buildWorkflowId=workflow_id)


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Cancelling a running build workflow through the policy ARN with a version suffix is
    refused as invalid and leaves the workflow running; the unversioned ARN then cancels it.
    """
    bedrock = ctx.client("bedrock")
    policy_arn = bedrock.create_automated_reasoning_policy(
        name=ctx.unique_name("sim2real-arcancel-"),
        tags=[{"key": "sim2real", "value": CHECK}],
    )["policyArn"]
    ctx.on_cleanup(lambda arn=policy_arn: _drop_policy(bedrock, arn))
    arn_shape = (rf"arn:aws(-[^:]+)?:bedrock:{re.escape(ctx.region)}:{ctx.account}"
                 r":automated-reasoning-policy/[a-z0-9]{12}")
    assert re.fullmatch(arn_shape, policy_arn), f"the created policy ARN has an unexpected shape: {policy_arn!r}"

    workflow_id = bedrock.start_automated_reasoning_policy_build_workflow(
        policyArn=policy_arn,
        buildWorkflowType="INGEST_CONTENT",
        sourceContent={"workflowContent": {"documents": [{
            "document": _RULES_TEXT,
            "documentContentType": "txt",
            "documentName": "lending-rules.txt",
        }]}},
    )["buildWorkflowId"]
    assert re.fullmatch(_WORKFLOW_ID, workflow_id), f"the started workflow id has an unexpected shape: {workflow_id!r}"

    versioned = f"{policy_arn}:1"
    code, message = _refusal(lambda: bedrock.cancel_automated_reasoning_policy_build_workflow(
        policyArn=versioned, buildWorkflowId=workflow_id))
    assert code == "ValidationException", f"cancel through {versioned!r} answered {code!r}: {message!r}"
    assert message == f"PolicyArn: +{versioned} should not contain version.", (
        f"refusal message was {message!r}"
    )

    held = _workflow(bedrock, policy_arn, workflow_id)["status"]
    assert held in _RUNNING, f"after the refused cancel the workflow is {held!r}, not running"

    # Legal neighbour: the same cancel through the unversioned ARN is accepted and takes effect.
    accepted = bedrock.cancel_automated_reasoning_policy_build_workflow(
        policyArn=policy_arn, buildWorkflowId=workflow_id)
    assert accepted["ResponseMetadata"]["HTTPStatusCode"] == 202, (
        f"the unversioned cancel answered HTTP {accepted['ResponseMetadata']['HTTPStatusCode']!r}"
    )
    left = ctx.time_left()
    cap = 600.0 if left is None else max(5.0, min(600.0, left - 90.0))
    deadline = time.monotonic() + cap
    while True:
        status = _workflow(bedrock, policy_arn, workflow_id)["status"]
        if status in _FINISHED:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the cancelled workflow is still {status!r} after {cap:.0f}s")
        time.sleep(2)
    assert status == "CANCELLED", f"the accepted cancel ended the workflow {status!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
