"""build-workflow-on-deleted-policy-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "build-workflow-on-deleted-policy-rejected"
GROUP = "state-machine"
SERVICES = ["bedrock"]

_SOURCE = {"workflowContent": {"documents": [{
    "document": (b"A parcel heavier than thirty kilograms ships by freight. A parcel sent "
                 b"abroad needs a customs form. Freight parcels are never sent overnight."),
    "documentContentType": "txt",
    "documentName": "shipping-rules.txt",
}]}}
_FINISHED = {"COMPLETED", "FAILED", "CANCELLED"}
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


def _new_policy(ctx, bedrock, label):
    arn = bedrock.create_automated_reasoning_policy(
        name=ctx.unique_name(f"sim2real-ar{label}-"),
        tags=[{"key": "sim2real", "value": CHECK}],
    )["policyArn"]
    ctx.on_cleanup(lambda a=arn: _drop_policy(bedrock, a))
    arn_shape = (rf"arn:aws(-[^:]+)?:bedrock:{re.escape(ctx.region)}:{ctx.account}"
                 r":automated-reasoning-policy/[a-z0-9]{12}")
    assert re.fullmatch(arn_shape, arn), f"the created {label} policy ARN has an unexpected shape: {arn!r}"
    return arn


def _start(bedrock, policy_arn):
    return bedrock.start_automated_reasoning_policy_build_workflow(
        policyArn=policy_arn, buildWorkflowType="INGEST_CONTENT", sourceContent=_SOURCE)


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once a policy is deleted, starting a build workflow on its ARN is refused as not found,
    while the identical start on a live twin policy is accepted.
    """
    bedrock = ctx.client("bedrock")
    live = _new_policy(ctx, bedrock, "live")
    gone = _new_policy(ctx, bedrock, "gone")

    bedrock.delete_automated_reasoning_policy(policyArn=gone)
    deadline = time.monotonic() + 120
    while True:
        try:
            bedrock.get_automated_reasoning_policy(policyArn=gone)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                break
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the deleted policy was still readable after 120s")
        time.sleep(2)

    code, message = _refusal(lambda: _start(bedrock, gone))
    assert code == "ResourceNotFoundException", f"start on the deleted policy answered {code!r}: {message!r}"
    assert message == "Policy was not found", f"refusal message was {message!r}"

    code, message = _refusal(
        lambda: bedrock.list_automated_reasoning_policy_build_workflows(policyArn=gone))
    assert code == "ResourceNotFoundException", (
        f"listing workflows of the deleted policy answered {code!r}: {message!r}"
    )

    # Twin control: the identical start on the live policy is accepted and its workflow lists.
    workflow_id = _start(bedrock, live)["buildWorkflowId"]
    assert re.fullmatch(_WORKFLOW_ID, workflow_id), f"the started workflow id has an unexpected shape: {workflow_id!r}"
    listed = [w["buildWorkflowId"]
              for page in bedrock.get_paginator(
                  "list_automated_reasoning_policy_build_workflows").paginate(policyArn=live)
              for w in page["automatedReasoningPolicyBuildWorkflowSummaries"]]
    assert listed == [workflow_id], f"the live policy lists workflows {listed!r}"

    bedrock.cancel_automated_reasoning_policy_build_workflow(
        policyArn=live, buildWorkflowId=workflow_id)
    left = ctx.time_left()
    cap = 600.0 if left is None else max(5.0, min(600.0, left - 90.0))
    deadline = time.monotonic() + cap
    while True:
        status = bedrock.get_automated_reasoning_policy_build_workflow(
            policyArn=live, buildWorkflowId=workflow_id)["status"]
        if status in _FINISHED:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the control workflow is still {status!r} after {cap:.0f}s")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
