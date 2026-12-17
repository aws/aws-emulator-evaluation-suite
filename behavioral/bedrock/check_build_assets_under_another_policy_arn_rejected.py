"""build-assets-under-another-policy-arn-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "build-assets-under-another-policy-arn-rejected"
GROUP = "build-workflow-assets"
SERVICES = ["bedrock"]

_DEFINITION = {
    "version": "1",
    "types": [],
    "variables": [
        {"name": "isNightShift", "type": "BOOL", "description": "Whether the shift runs overnight."},
        {"name": "earnsPremium", "type": "BOOL", "description": "Whether the shift pays a premium."},
    ],
    "rules": [{"id": "RULESHIFTPAY", "expression": "(=> isNightShift earnsPremium)"}],
}

_DONE = ("COMPLETED", "FAILED", "CANCELLED")
_WORKFLOW_ID = re.compile(r"^[a-f0-9]{8}-?[a-f0-9]{4}-?4[a-f0-9]{3}-?[89ab][a-f0-9]{3}-?[a-f0-9]{12}$")


def _refusal(call):
    """The (code, message) the call is refused with; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _wait_done(bedrock, arn, workflow_id, ctx):
    """Read the build workflow until its status is terminal, and return that read."""
    left = ctx.time_left()
    stop = time.monotonic() + max(30.0, (300.0 if left is None else left) - 60.0)
    while True:
        seen = bedrock.get_automated_reasoning_policy_build_workflow(policyArn=arn, buildWorkflowId=workflow_id)
        if seen["status"] in _DONE:
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"build workflow still {seen['status']!r} at its deadline")
        time.sleep(2)


def _gone_ok(undo):
    """Wrap undo() so ResourceNotFoundException alone counts as already deleted."""
    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return go


def _new_policy(bedrock, ctx, label):
    arn = bedrock.create_automated_reasoning_policy(
        name=ctx.unique_name(f"sim2real-ar{label}-"),
        tags=[{"key": "sim2real", "value": CHECK}],
    )["policyArn"]
    ctx.on_cleanup(_gone_ok(lambda a=arn: bedrock.delete_automated_reasoning_policy(policyArn=a, force=True)))
    shape = rf"^arn:aws(-[^:]+)?:bedrock:{re.escape(ctx.region)}:[0-9]{{12}}:automated-reasoning-policy/[a-z0-9]{{12}}$"
    assert re.fullmatch(shape, arn), f"new {label} policy ARN is not an unversioned policy ARN of this Region"
    return arn


def _workflow_ids(bedrock, arn):
    ids, token = set(), None
    while True:
        page = bedrock.list_automated_reasoning_policy_build_workflows(
            policyArn=arn, **({"nextToken": token} if token else {})
        )
        ids |= {s["buildWorkflowId"] for s in page["automatedReasoningPolicyBuildWorkflowSummaries"]}
        token = page.get("nextToken")
        if not token:
            return ids


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A build workflow's result assets are reachable only under the policy that ran the build: the
    same workflow id under another policy's ARN is ResourceNotFoundException, and stays readable
    under its own policy."""
    bedrock = ctx.client("bedrock")
    owner_arn = _new_policy(bedrock, ctx, "owner")
    other_arn = _new_policy(bedrock, ctx, "other")

    workflow_id = bedrock.start_automated_reasoning_policy_build_workflow(
        policyArn=owner_arn, buildWorkflowType="IMPORT_POLICY", sourceContent={"policyDefinition": _DEFINITION}
    )["buildWorkflowId"]

    def _drop():
        final = _wait_done(bedrock, owner_arn, workflow_id, ctx)
        bedrock.delete_automated_reasoning_policy_build_workflow(
            policyArn=owner_arn, buildWorkflowId=workflow_id, lastUpdatedAt=final["updatedAt"]
        )

    ctx.on_cleanup(_gone_ok(_drop))
    assert _WORKFLOW_ID.fullmatch(workflow_id), f"build workflow id {workflow_id!r} is not a UUID"
    final = _wait_done(bedrock, owner_arn, workflow_id, ctx)
    assert final["status"] == "COMPLETED", f"import build ended {final['status']!r}, expected 'COMPLETED'"

    def _report(arn):
        return bedrock.get_automated_reasoning_policy_build_workflow_result_assets(
            policyArn=arn, buildWorkflowId=workflow_id, assetType="QUALITY_REPORT"
        )

    owned = _report(owner_arn)["buildWorkflowAssets"]["qualityReport"]
    assert owned["ruleCount"] == 1, f"owner's quality report counts {owned['ruleCount']!r} rules, expected 1"

    code, message = _refusal(lambda: _report(other_arn))
    assert code == "ResourceNotFoundException", f"assets under another policy refused with {code!r}"
    head, tail = "Workflow execution not found for policy ", " and execution ID " + workflow_id
    assert message.startswith(head) and message.endswith(tail), (
        f"refusal message {message!r} does not name the policy asked for and the workflow id"
    )
    assert message[len(head):-len(tail)] == other_arn, "refusal message names a policy other than the one asked for"

    other_ids = _workflow_ids(bedrock, other_arn)
    assert workflow_id not in other_ids, "the other policy lists the owner's build workflow"
    assert workflow_id in _workflow_ids(bedrock, owner_arn), "the owner policy does not list its own build workflow"

    again = _report(owner_arn)["buildWorkflowAssets"]["qualityReport"]
    assert again == owned, f"owner's quality report changed after the refused read: {again!r} vs {owned!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
