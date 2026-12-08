"""next-scenario-drawn-from-generated-scenarios."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "next-scenario-drawn-from-generated-scenarios"
GROUP = "build-workflow-scenarios"
SERVICES = ["bedrock"]

_ARN = re.compile(r"^arn:aws(-[^:]+)?:bedrock:[a-z0-9-]{1,20}:[0-9]{12}:automated-reasoning-policy/[a-z0-9]{12}$")
_WORKFLOW_ID = re.compile(r"^[a-f0-9]{8}-?[a-f0-9]{4}-?4[a-f0-9]{3}-?[89ab][a-f0-9]{3}-?[a-f0-9]{12}$")

_DEFINITION = {
    "version": "1",
    "types": [],
    "variables": [
        {"name": "isRaining", "type": "BOOL", "description": "Whether it is raining at the venue."},
        {"name": "concertMovedIndoors", "type": "BOOL", "description": "Whether the concert moves indoors."},
    ],
    "rules": [{"id": "RULEWEATHER1", "expression": "(=> isRaining concertMovedIndoors)"}],
}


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


def _flat(expression: str) -> str:
    """The expression with its layout whitespace collapsed."""
    return " ".join(expression.split())


@tags("axis:happy-path", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetAutomatedReasoningPolicyNextScenario after a scenario build returns one of the scenarios that
    build generated, citing only rules of the policy."""
    bedrock = ctx.client("bedrock")
    arn = bedrock.create_automated_reasoning_policy(
        name=ctx.unique_name("sim2real-arscen-"),
        policyDefinition=_DEFINITION,
        tags=[{"key": "sim2real", "value": CHECK}],
    )["policyArn"]
    ctx.on_cleanup(_teardown(
        lambda: bedrock.delete_automated_reasoning_policy(policyArn=arn, force=True), "ResourceNotFoundException"
    ))
    assert _ARN.match(arn), f"policy ARN {arn!r} does not have the documented form"

    workflow_id = bedrock.start_automated_reasoning_policy_build_workflow(
        policyArn=arn,
        buildWorkflowType="GENERATE_POLICY_SCENARIOS",
        sourceContent={"policyDefinition": _DEFINITION},
    )["buildWorkflowId"]
    ctx.on_cleanup(_teardown(lambda: _drop_workflow(bedrock, arn, workflow_id, ctx), "ResourceNotFoundException"))
    assert _WORKFLOW_ID.match(workflow_id), f"build workflow id {workflow_id!r} does not have the documented form"
    status = _settled(bedrock, arn, workflow_id, ctx)["status"]
    assert status == "COMPLETED", f"scenario build ended {status!r}"

    generated = bedrock.get_automated_reasoning_policy_build_workflow_result_assets(
        policyArn=arn, buildWorkflowId=workflow_id, assetType="POLICY_SCENARIOS"
    )["buildWorkflowAssets"]["policyScenarios"]["policyScenarios"]
    assert generated, "the scenario build produced no scenarios"
    pool = {
        (_flat(s["expression"]), _flat(s["alternateExpression"]), s["expectedResult"], tuple(s["ruleIds"]))
        for s in generated
    }

    answer = bedrock.get_automated_reasoning_policy_next_scenario(policyArn=arn, buildWorkflowId=workflow_id)
    assert answer["policyArn"] == arn, f"next scenario names policy {answer['policyArn']!r}, expected {arn!r}"
    scenario = answer["scenario"]
    assert set(scenario["ruleIds"]) <= {"RULEWEATHER1"}, f"scenario cites rules {scenario['ruleIds']!r}"
    drawn = (
        _flat(scenario["expression"]),
        _flat(scenario["alternateExpression"]),
        scenario["expectedResult"],
        tuple(scenario["ruleIds"]),
    )
    assert drawn in pool, f"next scenario {drawn!r} is not among the generated scenarios {sorted(pool)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
