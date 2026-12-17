"""ingest-content-with-existing-definition-merges-new-rules."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ingest-content-with-existing-definition-merges-new-rules"
GROUP = "automated-reasoning"
SERVICES = ["bedrock"]

_DONE = {"COMPLETED", "FAILED", "CANCELLED"}

_LEAVE_DEFINITION = {
    "version": "1.0",
    "types": [
        {
            "name": "StaffCategory",
            "description": "The employment category of a staff member.",
            "values": [
                {"value": "SALARIED", "description": "A salaried staff member."},
                {"value": "HOURLY", "description": "An hourly staff member."},
            ],
        }
    ],
    "variables": [
        {"name": "staffCategory", "type": "StaffCategory", "description": "The staff member's category."},
        {"name": "tenureMonths", "type": "INT", "description": "Months of continuous service."},
        {"name": "mayTakeSabbatical", "type": "BOOL", "description": "Whether a sabbatical is allowed."},
    ],
    "rules": [
        {
            "id": "SABBATICAL01",
            "expression": "(=> (and (= staffCategory SALARIED) (>= tenureMonths 60)) mayTakeSabbatical)",
        },
    ],
}

_BIKE_RULES = (
    b"Bicycle Storage Rules\n\n"
    b"A staff member may use the indoor bicycle room only if they hold a bicycle room badge. "
    b"A bicycle room badge is issued only to staff members who completed the cycling safety course. "
    b"Bicycles left in the bicycle room for more than 14 days are removed."
)


def _await_build(bedrock, arn: str, build_id: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        seen = bedrock.get_automated_reasoning_policy_build_workflow(policyArn=arn, buildWorkflowId=build_id)
        if seen["status"] in _DONE:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"build workflow still {seen['status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _remove_policy(bedrock, arn: str, build_id: str) -> None:
    """Delete the policy only once its build workflow is no longer running."""
    try:
        status = bedrock.get_automated_reasoning_policy_build_workflow(
            policyArn=arn, buildWorkflowId=build_id
        )["status"]
        if status not in _DONE:
            bedrock.cancel_automated_reasoning_policy_build_workflow(policyArn=arn, buildWorkflowId=build_id)
            _await_build(bedrock, arn, build_id, 240.0)
        bedrock.delete_automated_reasoning_policy(policyArn=arn, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _signature(definition: dict) -> tuple:
    types = sorted((t["name"], tuple(sorted(v["value"] for v in t["values"]))) for t in definition["types"])
    variables = sorted((v["name"], v["type"]) for v in definition["variables"])
    return types, variables


def _described(definition: dict) -> tuple:
    """Each type with its description and value descriptions, and each variable with its description."""
    types = sorted(
        (t["name"], t.get("description"), tuple(sorted((v["value"], v.get("description")) for v in t["values"])))
        for t in definition["types"]
    )
    variables = sorted((v["name"], v["type"], v.get("description")) for v in definition["variables"])
    return types, variables


def _tokens(expression: str) -> list[str]:
    """An SMT-LIB expression as its token sequence, since whitespace between tokens carries no meaning."""
    return re.findall(r"[()]|[^\s()]+", expression)


def _symbols(expression: str) -> set[str]:
    return set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", expression))


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An INGEST_CONTENT build handed the policy's full current definition with a new document keeps
    every existing type, variable and rule unchanged, and adds rules over variables drawn from the new
    document.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/create-automated-reasoning-policy.html
    """
    bedrock = ctx.client("bedrock")
    created = bedrock.create_automated_reasoning_policy(
        name=ctx.unique_name("sim2real-armerge-"),
        policyDefinition=_LEAVE_DEFINITION,
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    arn = created["policyArn"]
    ctx.on_cleanup(
        lambda: _teardown_unbuilt(bedrock, arn)
    )

    current = bedrock.export_automated_reasoning_policy_version(policyArn=arn)["policyDefinition"]
    assert _signature(current) == _signature(_LEAVE_DEFINITION), (
        f"the exported draft definition is {_signature(current)!r}"
    )

    started = bedrock.start_automated_reasoning_policy_build_workflow(
        policyArn=arn,
        buildWorkflowType="INGEST_CONTENT",
        sourceContent={
            "policyDefinition": current,
            "workflowContent": {
                "documents": [
                    {
                        "document": _BIKE_RULES,
                        "documentContentType": "txt",
                        "documentName": "bicycle-room.txt",
                        "documentDescription": "Rules for the indoor bicycle room.",
                    }
                ]
            },
        },
    )
    build_id = started["buildWorkflowId"]
    ctx.on_cleanup(lambda b=build_id: _remove_policy(bedrock, arn, b))

    left = ctx.time_left()
    finished = _await_build(bedrock, arn, build_id, max(60.0, (600.0 if left is None else left) - 90.0))
    assert finished["status"] == "COMPLETED", f"the ingest build ended {finished['status']!r}"

    merged = bedrock.get_automated_reasoning_policy_build_workflow_result_assets(
        policyArn=arn, buildWorkflowId=build_id, assetType="POLICY_DEFINITION"
    )["buildWorkflowAssets"]["policyDefinition"]
    merged_types, merged_vars = _signature(merged)
    want_types, want_vars = _signature(_LEAVE_DEFINITION)
    missing_types = sorted(set(want_types) - set(merged_types))
    assert not missing_types, f"the merged definition lost existing types {missing_types!r}"
    missing_vars = sorted(set(want_vars) - set(merged_vars))
    assert not missing_vars, f"the merged definition lost existing variables {missing_vars!r}"
    kept_types, kept_vars = _described(_LEAVE_DEFINITION)
    now_types, now_vars = _described(merged)
    changed_types = sorted(t[0] for t in set(kept_types) - set(now_types))
    assert not changed_types, f"the merged definition rewrote the description or values of types {changed_types!r}"
    changed_vars = sorted(v[0] for v in set(kept_vars) - set(now_vars))
    assert not changed_vars, f"the merged definition rewrote the description of variables {changed_vars!r}"
    rules = {r["id"]: r["expression"] for r in merged["rules"]}
    want_rule = _LEAVE_DEFINITION["rules"][0]
    kept_rule = rules.get(want_rule["id"])
    assert kept_rule is not None and _tokens(kept_rule) == _tokens(want_rule["expression"]), (
        f"the existing rule now reads {kept_rule!r}"
    )
    added = sorted({name for name, _ in merged_vars} - {name for name, _ in want_vars})
    assert added, "the merged definition adds no variable from the new document"
    new_rules = {rid: expr for rid, expr in rules.items() if rid != want_rule["id"]}
    using = sorted(rid for rid, expr in new_rules.items() if _symbols(expr) & set(added))
    assert using, (
        f"none of the {len(new_rules)} added rule(s) uses any of the added variables {added!r}"
    )

def _teardown_unbuilt(bedrock, arn: str) -> None:
    """Delete a policy that never got a build workflow."""
    try:
        bedrock.delete_automated_reasoning_policy(policyArn=arn, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
