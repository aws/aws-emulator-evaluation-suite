"""ingest-content-build-with-repair-assets-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ingest-content-build-with-repair-assets-rejected"
GROUP = "validation"
SERVICES = ["bedrock"]

_ENDED = ("COMPLETED", "FAILED", "CANCELLED")


def _content():
    """A starting definition with one repair annotation, as a refinement would send it."""
    return {
        "policyDefinition": {
            "version": "1.0",
            "types": [],
            "variables": [
                {"name": "seatsHeld", "type": "INT", "description": "Seats held for the event."}
            ],
            "rules": [{"id": "SEAT00000001", "expression": "(<= seatsHeld 8)"}],
        },
        "workflowContent": {
            "policyRepairAssets": {
                "annotations": [
                    {
                        "addVariable": {
                            "name": "aisleSeat",
                            "type": "BOOL",
                            "description": "Whether one held seat is on the aisle.",
                        }
                    }
                ]
            }
        },
    }


def _code_and_message(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the start to be refused, but it was accepted: {answer!r}")


def _workflows(bedrock, policy_arn):
    seen, token = [], None
    while True:
        args = {"policyArn": policy_arn}
        if token:
            args["nextToken"] = token
        page = bedrock.list_automated_reasoning_policy_build_workflows(**args)
        seen += page["automatedReasoningPolicyBuildWorkflowSummaries"]
        token = page.get("nextToken")
        if not token:
            return seen


def _until_ended(bedrock, policy_arn, wid, limit_s):
    deadline = time.monotonic() + limit_s
    while True:
        wf = bedrock.get_automated_reasoning_policy_build_workflow(
            policyArn=policy_arn, buildWorkflowId=wid
        )
        if wf["status"] in _ENDED:
            return wf
        if time.monotonic() > deadline:
            raise AssertionError(f"build workflow still {wf['status']!r} after {limit_s:.0f}s")
        time.sleep(2)


def _wait_allowance(ctx):
    """900 s for the build, or the runner's remaining time less room for teardown."""
    left = ctx.time_left()
    return 900.0 if left is None else max(30.0, min(900.0, left - 120.0))


def _discard_workflow(bedrock, policy_arn, wid):
    """Delete the workflow after it ends; only its not-found means it is gone."""
    try:
        wf = _until_ended(bedrock, policy_arn, wid, 300)
        bedrock.delete_automated_reasoning_policy_build_workflow(
            policyArn=policy_arn, buildWorkflowId=wid, lastUpdatedAt=wf["updatedAt"]
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _discard_policy(bedrock, policy_arn):
    try:
        bedrock.delete_automated_reasoning_policy(policyArn=policy_arn, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An INGEST_CONTENT build refuses repair annotations as its content and starts nothing, while
    the identical content under REFINE_POLICY is accepted and completes.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_AutomatedReasoningPolicyWorkflowTypeContent.html
    """
    bedrock = ctx.client("bedrock")
    policy_arn = bedrock.create_automated_reasoning_policy(
        name=ctx.unique_name("sim2real-armatch-"),
        description="Workflow type and content pairing",
        tags=[{"key": "sim2real", "value": CHECK}],
    )["policyArn"]
    ctx.on_cleanup(lambda arn=policy_arn: _discard_policy(bedrock, arn))

    def _launch(kind):
        began = bedrock.start_automated_reasoning_policy_build_workflow(
            policyArn=policy_arn, buildWorkflowType=kind, sourceContent=_content()
        )
        ctx.on_cleanup(lambda w=began["buildWorkflowId"]: _discard_workflow(bedrock, policy_arn, w))
        return began

    refused = _code_and_message(lambda: _launch("INGEST_CONTENT"))
    assert refused == ("ValidationException", "Invalid content for workflow type."), (
        f"INGEST_CONTENT with repair annotations gave {refused!r}"
    )
    assert _workflows(bedrock, policy_arn) == [], "the refused start left a build workflow"

    wid = _launch("REFINE_POLICY")["buildWorkflowId"]
    ended = _until_ended(bedrock, policy_arn, wid, _wait_allowance(ctx))
    assert ended["status"] == "COMPLETED", (
        f"the same content under REFINE_POLICY ended {ended['status']!r}, expected COMPLETED"
    )
    deadline = time.monotonic() + 60
    kinds = [w["buildWorkflowType"] for w in _workflows(bedrock, policy_arn)]
    while kinds != ["REFINE_POLICY"] and time.monotonic() < deadline:
        time.sleep(2)
        kinds = [w["buildWorkflowType"] for w in _workflows(bedrock, policy_arn)]
    assert kinds == ["REFINE_POLICY"], f"the policy lists workflows of types {kinds!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
