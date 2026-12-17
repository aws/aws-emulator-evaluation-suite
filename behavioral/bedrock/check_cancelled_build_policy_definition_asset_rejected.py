"""cancelled-build-policy-definition-asset-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancelled-build-policy-definition-asset-rejected"
GROUP = "build-workflow-assets"
SERVICES = ["bedrock"]

_TERMINAL = ("COMPLETED", "FAILED", "CANCELLED")

# A document ingest usually runs for minutes; a cancel that reaches an already completed build is
# accepted and leaves it COMPLETED, so a build the cancel missed is dropped and a fresh one started.
_ATTEMPTS = 3
_REFUSED_PREFIX = "Workflow execution status CANCELLED does not allow retrieving asset POLICY_DEFINITION. Policy: "
_HANDBOOK = (
    b"Trail office rules. A hiker who carries a permit may enter the north trail. "
    b"A hiker under sixteen years old may enter only with an adult. "
    b"Dogs are allowed on the south trail when they are kept on a leash. "
    b"Campfires are forbidden whenever the fire danger rating is high."
)

_DEFINITION = {
    "version": "1",
    "types": [],
    "variables": [
        {"name": "isRaining", "type": "BOOL", "description": "rain"},
        {"name": "hasPrecipitation", "type": "BOOL", "description": "wet"},
        {"name": "needsUmbrella", "type": "BOOL", "description": "Whether a walker should carry an umbrella."},
    ],
    "rules": [
        {"id": "RULEWEATHER1", "expression": "(=> isRaining needsUmbrella)"},
        {"id": "RULEWEATHER2", "expression": "(=> hasPrecipitation needsUmbrella)"},
    ],
}


def _refusal(fn):
    """(code, message) of the refused call; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _swallow_gone(undo, *codes):
    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _terminal(bedrock, policy_arn, workflow_id, ctx):
    left = ctx.time_left()
    deadline = time.monotonic() + max(60.0, (600.0 if left is None else left) - 90.0)
    while True:
        rec = bedrock.get_automated_reasoning_policy_build_workflow(
            policyArn=policy_arn, buildWorkflowId=workflow_id
        )
        if rec["status"] in _TERMINAL:
            return rec
        if time.monotonic() > deadline:
            raise AssertionError(f"workflow still {rec['status']!r} at the deadline")
        time.sleep(2)


def _drop(bedrock, policy_arn, workflow_id, ctx):
    rec = _terminal(bedrock, policy_arn, workflow_id, ctx)
    bedrock.delete_automated_reasoning_policy_build_workflow(
        policyArn=policy_arn, buildWorkflowId=workflow_id, lastUpdatedAt=rec["updatedAt"]
    )


def _definition_asset(bedrock, policy_arn, workflow_id):
    return bedrock.get_automated_reasoning_policy_build_workflow_result_assets(
        policyArn=policy_arn, buildWorkflowId=workflow_id, assetType="POLICY_DEFINITION"
    )


def _cancelled_ingest(bedrock, policy_arn, ctx):
    """Id of a document ingest build cancelled before it completed."""
    ends = []
    for _ in range(_ATTEMPTS):
        workflow_id = bedrock.start_automated_reasoning_policy_build_workflow(
            policyArn=policy_arn, buildWorkflowType="INGEST_CONTENT",
            sourceContent={"workflowContent": {"documents": [{
                "document": _HANDBOOK, "documentContentType": "txt", "documentName": "trail-office-rules",
            }]}},
        )["buildWorkflowId"]
        ctx.on_cleanup(_swallow_gone(
            lambda w=workflow_id: _drop(bedrock, policy_arn, w, ctx), "ResourceNotFoundException"
        ))
        bedrock.cancel_automated_reasoning_policy_build_workflow(policyArn=policy_arn, buildWorkflowId=workflow_id)
        ended = _terminal(bedrock, policy_arn, workflow_id, ctx)
        if ended["status"] == "CANCELLED":
            return workflow_id
        ends.append(ended["status"])
        _drop(bedrock, policy_arn, workflow_id, ctx)
    raise AssertionError(f"no ingest build was cancelled before it ended; they ended {ends!r}")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The POLICY_DEFINITION asset is served only for a completed build: a build cancelled before it
    completes is refused it, while a completed build of the same policy still serves it.
    """
    bedrock = ctx.client("bedrock")
    made = bedrock.create_automated_reasoning_policy(
        name=ctx.unique_name("sim2real-arcancel-"),
        description="sim2real cancelled build assets",
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    policy_arn = made["policyArn"]
    ctx.on_cleanup(_swallow_gone(
        lambda: bedrock.delete_automated_reasoning_policy(policyArn=policy_arn, force=True),
        "ResourceNotFoundException",
    ))

    imported = bedrock.start_automated_reasoning_policy_build_workflow(
        policyArn=policy_arn, buildWorkflowType="IMPORT_POLICY",
        sourceContent={"policyDefinition": _DEFINITION},
    )["buildWorkflowId"]
    ctx.on_cleanup(_swallow_gone(
        lambda: _drop(bedrock, policy_arn, imported, ctx), "ResourceNotFoundException"
    ))
    done = _terminal(bedrock, policy_arn, imported, ctx)
    assert done["status"] == "COMPLETED", f"the import build ended {done['status']!r}"
    control = _definition_asset(bedrock, policy_arn, imported)["buildWorkflowAssets"]["policyDefinition"]
    rule_ids = sorted(r["id"] for r in control["rules"])
    assert rule_ids == ["RULEWEATHER1", "RULEWEATHER2"], f"the completed build's definition rules {rule_ids!r}"

    cancelled = _cancelled_ingest(bedrock, policy_arn, ctx)

    code, message = _refusal(lambda: _definition_asset(bedrock, policy_arn, cancelled))
    tail = f", execution ID: {cancelled}"
    assert code == "ValidationException" and message.startswith(_REFUSED_PREFIX) and message.endswith(tail), (
        f"POLICY_DEFINITION of a cancelled build was refused with {(code, message)!r}, expected "
        f"ValidationException with a message starting {_REFUSED_PREFIX!r} and ending {tail!r}"
    )

    again = _definition_asset(bedrock, policy_arn, imported)["buildWorkflowAssets"]["policyDefinition"]
    assert sorted(r["id"] for r in again["rules"]) == rule_ids, "the completed build's asset changed"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
