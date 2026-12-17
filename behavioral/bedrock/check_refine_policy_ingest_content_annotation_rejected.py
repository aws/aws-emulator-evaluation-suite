"""refine-policy-ingest-content-annotation-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refine-policy-ingest-content-annotation-rejected"
GROUP = "validation"
SERVICES = ["bedrock"]

_TERMINAL = ("COMPLETED", "FAILED", "CANCELLED")

_STARTING_DEFINITION = {
    "version": "1.0",
    "types": [],
    "variables": [
        {
            "name": "cartSubtotal",
            "type": "INT",
            "description": "Subtotal of the shopping cart in whole dollars.",
        }
    ],
    "rules": [{"id": "CART00000001", "expression": "(>= cartSubtotal 0)"}],
}


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the start to be refused, but it was accepted: {result!r}")


def _workflow_ids(bedrock, policy_arn):
    ids = []
    token = None
    while True:
        kwargs = {"policyArn": policy_arn}
        if token:
            kwargs["nextToken"] = token
        page = bedrock.list_automated_reasoning_policy_build_workflows(**kwargs)
        ids += [w["buildWorkflowId"] for w in page["automatedReasoningPolicyBuildWorkflowSummaries"]]
        token = page.get("nextToken")
        if not token:
            return ids


def _wait_terminal(bedrock, policy_arn, workflow_id, budget_s):
    deadline = time.monotonic() + budget_s
    while True:
        got = bedrock.get_automated_reasoning_policy_build_workflow(
            policyArn=policy_arn, buildWorkflowId=workflow_id
        )
        if got["status"] in _TERMINAL:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(
                f"build workflow still {got['status']!r} after {budget_s:.0f}s"
            )
        time.sleep(2)


def _budget(ctx):
    """Seconds the build may take: 900, or the runner's remaining time less a cleanup margin."""
    left = ctx.time_left()
    return 900.0 if left is None else max(30.0, min(900.0, left - 120.0))


def _remove_workflow(bedrock, policy_arn, workflow_id):
    """Wait for the workflow to finish, then delete it; only its not-found means it is gone."""
    try:
        done = _wait_terminal(bedrock, policy_arn, workflow_id, 300)
        bedrock.delete_automated_reasoning_policy_build_workflow(
            policyArn=policy_arn, buildWorkflowId=workflow_id, lastUpdatedAt=done["updatedAt"]
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _remove_policy(bedrock, policy_arn):
    try:
        bedrock.delete_automated_reasoning_policy(policyArn=policy_arn, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A REFINE_POLICY build refuses an ingestContent repair annotation and starts no workflow,
    while the same start carrying an addVariable annotation builds a definition holding it.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_AutomatedReasoningPolicyAnnotation.html
    """
    bedrock = ctx.client("bedrock")
    name = ctx.unique_name("sim2real-arrefine-")
    policy_arn = bedrock.create_automated_reasoning_policy(
        name=name,
        description="Refinement annotation types",
        tags=[{"key": "sim2real", "value": CHECK}],
    )["policyArn"]
    ctx.on_cleanup(lambda arn=policy_arn: _remove_policy(bedrock, arn))

    def _start(annotation):
        return bedrock.start_automated_reasoning_policy_build_workflow(
            policyArn=policy_arn,
            buildWorkflowType="REFINE_POLICY",
            sourceContent={
                "policyDefinition": _STARTING_DEFINITION,
                "workflowContent": {"policyRepairAssets": {"annotations": [annotation]}},
            },
        )

    def _start_and_register(annotation):
        started = _start(annotation)
        wid = started["buildWorkflowId"]
        ctx.on_cleanup(lambda w=wid: _remove_workflow(bedrock, policy_arn, w))
        return started

    code, message = _refusal(
        lambda: _start_and_register(
            {"ingestContent": {"content": "Carts over 50 dollars qualify for free delivery."}}
        )
    )
    assert (code, message) == ("ValidationException", (
        "ingestContent is not a supported annotation type for policy repair"
    )), (
        f"an ingestContent annotation on REFINE_POLICY gave {(code, message)!r}"
    )
    after_refusal = _workflow_ids(bedrock, policy_arn)
    assert after_refusal == [], (
        f"the refused start left {len(after_refusal)} build workflow(s) on the policy"
    )

    started = _start_and_register(
        {
            "addVariable": {
                "name": "freeDelivery",
                "type": "BOOL",
                "description": "Whether the cart ships without a delivery charge.",
            }
        }
    )
    workflow_id = started["buildWorkflowId"]
    assert started["policyArn"] == policy_arn, (
        f"the accepted start names a different policy (shape {started['policyArn'][:20]!r}...)"
    )
    final = _wait_terminal(bedrock, policy_arn, workflow_id, _budget(ctx))
    assert final["status"] == "COMPLETED", (
        f"the addVariable refinement ended {final['status']!r}, expected COMPLETED"
    )
    assert final["buildWorkflowType"] == "REFINE_POLICY", (
        f"workflow type read back as {final['buildWorkflowType']!r}"
    )

    asset = bedrock.get_automated_reasoning_policy_build_workflow_result_assets(
        policyArn=policy_arn, buildWorkflowId=workflow_id, assetType="POLICY_DEFINITION"
    )["buildWorkflowAssets"]["policyDefinition"]
    variables = {v["name"]: v["type"] for v in asset["variables"]}
    assert variables == {"cartSubtotal": "INT", "freeDelivery": "BOOL"}, (
        f"refined definition holds variables {variables!r}, expected the starting one "
        "plus the annotated freeDelivery"
    )
    deadline = time.monotonic() + 60
    listed = _workflow_ids(bedrock, policy_arn)
    while listed != [workflow_id] and time.monotonic() < deadline:
        time.sleep(2)
        listed = _workflow_ids(bedrock, policy_arn)
    assert listed == [workflow_id], (
        f"the policy lists {len(listed)} build workflow(s), expected only the accepted one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
