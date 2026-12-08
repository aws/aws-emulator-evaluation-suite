"""next-scenario-without-scenario-build-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "next-scenario-without-scenario-build-rejected"
GROUP = "build-workflow-scenarios"
SERVICES = ["bedrock"]

_ARN = re.compile(r"^arn:aws(-[^:]+)?:bedrock:[a-z0-9-]{1,20}:[0-9]{12}:automated-reasoning-policy/[a-z0-9]{12}$")
_WORKFLOW_ID = re.compile(r"^[a-f0-9]{8}-?[a-f0-9]{4}-?4[a-f0-9]{3}-?[89ab][a-f0-9]{3}-?[a-f0-9]{12}$")
_DEFINITION = {
    "version": "1",
    "types": [],
    "variables": [
        {"name": "ovenIsHot", "type": "BOOL", "description": "Whether the oven has reached baking heat."},
        {"name": "breadGoesIn", "type": "BOOL", "description": "Whether the dough is placed in the oven."},
    ],
    "rules": [{"id": "RULEBAKING01", "expression": "(=> breadGoesIn ovenIsHot)"}],
}

_NO_SCENARIOS = (
    "No scenario assets found. Scenarios are no longer generated as part of INGEST_CONTENT, REFINE_POLICY, "
    "and IMPORT_POLICY build workflows. Please start a separate build workflow with buildWorkflowType "
    "GENERATE_POLICY_SCENARIOS to generate scenarios."
)


def _wait_budget(ctx) -> float:
    left = ctx.time_left()
    return max(30.0, (240.0 if left is None else left) - 60.0)


def _poll(read, done, ctx, what):
    deadline = time.monotonic() + _wait_budget(ctx)
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never reached its terminal state; last read {seen!r}")
        time.sleep(2)


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """The (code, message) a call is refused with; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded: {answer!r}")


def _settled(bedrock, arn, workflow_id, ctx):
    return _poll(
        lambda: bedrock.get_automated_reasoning_policy_build_workflow(policyArn=arn, buildWorkflowId=workflow_id),
        lambda r: r["status"] in ("COMPLETED", "FAILED", "CANCELLED"),
        ctx,
        f"build workflow {workflow_id}",
    )


def _drop_workflow(bedrock, arn, workflow_id, ctx):
    final = _settled(bedrock, arn, workflow_id, ctx)
    bedrock.delete_automated_reasoning_policy_build_workflow(
        policyArn=arn, buildWorkflowId=workflow_id, lastUpdatedAt=final["updatedAt"]
    )


def _build(ctx, bedrock, arn, kind):
    workflow_id = bedrock.start_automated_reasoning_policy_build_workflow(
        policyArn=arn, buildWorkflowType=kind, sourceContent={"policyDefinition": _DEFINITION}
    )["buildWorkflowId"]
    ctx.on_cleanup(_teardown(lambda: _drop_workflow(bedrock, arn, workflow_id, ctx), "ResourceNotFoundException"))
    assert _WORKFLOW_ID.match(workflow_id), f"build workflow id {workflow_id!r} does not have the documented form"
    status = _settled(bedrock, arn, workflow_id, ctx)["status"]
    assert status == "COMPLETED", f"{kind} build ended {status!r}"
    return workflow_id


def _manifest(bedrock, arn, workflow_id):
    entries = bedrock.get_automated_reasoning_policy_build_workflow_result_assets(
        policyArn=arn, buildWorkflowId=workflow_id, assetType="ASSET_MANIFEST"
    )["buildWorkflowAssets"]["assetManifest"]["entries"]
    return {entry["assetType"] for entry in entries}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetAutomatedReasoningPolicyNextScenario on an import build, which generates no scenarios, is refused
    with ResourceNotFoundException; on a scenario build of the same policy it answers."""
    bedrock = ctx.client("bedrock")
    arn = bedrock.create_automated_reasoning_policy(
        name=ctx.unique_name("sim2real-arnoscen-"),
        policyDefinition=_DEFINITION,
        tags=[{"key": "sim2real", "value": CHECK}],
    )["policyArn"]
    ctx.on_cleanup(_teardown(
        lambda: bedrock.delete_automated_reasoning_policy(policyArn=arn, force=True), "ResourceNotFoundException"
    ))
    assert _ARN.match(arn), f"policy ARN {arn!r} does not have the documented form"

    imported = _build(ctx, bedrock, arn, "IMPORT_POLICY")
    got = _refusal(lambda: bedrock.get_automated_reasoning_policy_next_scenario(
        policyArn=arn, buildWorkflowId=imported
    ))
    assert got == ("ResourceNotFoundException", _NO_SCENARIOS), f"next scenario on an import build answered {got!r}"
    listed = _manifest(bedrock, arn, imported)
    assert "POLICY_SCENARIOS" not in listed, f"the import build lists {sorted(listed)!r}"

    scenarios = _build(ctx, bedrock, arn, "GENERATE_POLICY_SCENARIOS")
    assert "POLICY_SCENARIOS" in _manifest(bedrock, arn, scenarios), "the scenario build lists no scenario asset"
    answer = bedrock.get_automated_reasoning_policy_next_scenario(policyArn=arn, buildWorkflowId=scenarios)
    assert answer["policyArn"] == arn, f"next scenario names policy {answer['policyArn']!r}, expected {arn!r}"
    assert set(answer["scenario"]["ruleIds"]) <= {"RULEBAKING01"}, f"scenario {answer['scenario']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
