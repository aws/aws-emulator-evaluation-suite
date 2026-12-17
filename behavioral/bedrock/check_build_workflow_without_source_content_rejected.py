"""build-workflow-without-source-content-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "build-workflow-without-source-content-rejected"
GROUP = "validation"
SERVICES = ["bedrock"]

_DONE = ("COMPLETED", "FAILED", "CANCELLED")


def _policy_body() -> dict:
    return {
        "version": "1",
        "types": [],
        "variables": [
            {
                "name": "hasBoardingPass",
                "type": "BOOL",
                "description": "Whether the traveller holds a boarding pass for the flight.",
            },
            {
                "name": "mayEnterGate",
                "type": "BOOL",
                "description": "Whether the traveller is allowed through to the departure gate.",
            },
        ],
        "rules": [{"id": "GATE00000001", "expression": "(=> mayEnterGate hasBoardingPass)"}],
    }


def _rejection(call) -> tuple:
    """(code, message) the refused ``call`` raised; a call that goes through raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request should have been refused, but it returned {answer!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _summaries(bedrock, policy_arn: str) -> list:
    out, token = [], None
    while True:
        args = {"policyArn": policy_arn}
        if token:
            args["nextToken"] = token
        page = bedrock.list_automated_reasoning_policy_build_workflows(**args)
        out.extend(page["automatedReasoningPolicyBuildWorkflowSummaries"])
        token = page.get("nextToken")
        if not token:
            return out


def _until_done(bedrock, policy_arn: str, workflow_id: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        state = bedrock.get_automated_reasoning_policy_build_workflow(
            policyArn=policy_arn, buildWorkflowId=workflow_id
        )
        if state["status"] in _DONE:
            return state
        if time.monotonic() > deadline:
            raise AssertionError(f"workflow still {state['status']!r} after {budget_s}s")
        time.sleep(2)


def _stop_workflow(bedrock, policy_arn: str, workflow_id: str) -> None:
    """Cancel the workflow if it still runs, then wait for its terminal status."""
    state = bedrock.get_automated_reasoning_policy_build_workflow(
        policyArn=policy_arn, buildWorkflowId=workflow_id
    )
    if state["status"] not in _DONE and state["status"] != "CANCEL_REQUESTED":
        bedrock.cancel_automated_reasoning_policy_build_workflow(
            policyArn=policy_arn, buildWorkflowId=workflow_id
        )
    _until_done(bedrock, policy_arn, workflow_id, 600.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartAutomatedReasoningPolicyBuildWorkflow with no sourceContent payload is refused and
    records no workflow; the same IMPORT_POLICY start with a policy definition runs to COMPLETED.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_StartAutomatedReasoningPolicyBuildWorkflow.html
    """
    bedrock = ctx.client("bedrock")
    no_validation = ctx.client("bedrock", config=Config(parameter_validation=False))

    policy_arn = bedrock.create_automated_reasoning_policy(
        name=ctx.unique_name("sim2real-arsource-"),
        policyDefinition=_policy_body(),
        tags=[{"key": "sim2real", "value": CHECK}],
    )["policyArn"]
    ctx.on_cleanup(
        _teardown(
            lambda: bedrock.delete_automated_reasoning_policy(policyArn=policy_arn, force=True),
            "ResourceNotFoundException",
        )
    )

    refused = _rejection(
        lambda: no_validation.start_automated_reasoning_policy_build_workflow(
            policyArn=policy_arn, buildWorkflowType="IMPORT_POLICY"
        )
    )
    want = ("ValidationException", "Invalid content for workflow type.")
    assert refused == want, f"start with no sourceContent: expected {want!r}, got {refused!r}"

    left = _summaries(bedrock, policy_arn)
    assert left == [], f"the refused start still recorded workflows: {left!r}"

    accepted = bedrock.start_automated_reasoning_policy_build_workflow(
        policyArn=policy_arn,
        buildWorkflowType="IMPORT_POLICY",
        sourceContent={"policyDefinition": _policy_body()},
    )
    workflow_id = accepted["buildWorkflowId"]
    ctx.on_cleanup(lambda: _stop_workflow(bedrock, policy_arn, workflow_id))

    final = _until_done(bedrock, policy_arn, workflow_id, 900.0)
    assert final["status"] == "COMPLETED", (
        f"IMPORT_POLICY with a definition ended {final['status']!r}, expected COMPLETED"
    )
    assert final["buildWorkflowType"] == "IMPORT_POLICY", (
        f"the accepted workflow reads back as type {final['buildWorkflowType']!r}"
    )

    ids = [s["buildWorkflowId"] for s in _summaries(bedrock, policy_arn)]
    assert ids == [workflow_id], f"policy lists workflows {ids!r}, expected only the accepted one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
