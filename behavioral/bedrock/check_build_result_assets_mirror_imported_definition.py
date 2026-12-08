"""build-result-assets-mirror-imported-definition."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "build-result-assets-mirror-imported-definition"
GROUP = "build-workflow-assets"
SERVICES = ["bedrock"]

_ARN = re.compile(r"^arn:aws(-[^:]+)?:bedrock:[a-z0-9-]{1,20}:[0-9]{12}:automated-reasoning-policy/[a-z0-9]{12}$")
_WORKFLOW_ID = re.compile(r"^[a-f0-9]{8}-?[a-f0-9]{4}-?4[a-f0-9]{3}-?[89ab][a-f0-9]{3}-?[a-f0-9]{12}$")

# The unused variable is deliberate: the quality report must name it.
_IMPORTED = {
    "version": "1",
    "types": [
        {
            "name": "ShelfZone",
            "description": "The warehouse zone a parcel is stored in.",
            "values": [
                {"value": "COLD", "description": "Refrigerated storage."},
                {"value": "DRY", "description": "Ambient storage."},
            ],
        }
    ],
    "variables": [
        {"name": "parcelZone", "type": "ShelfZone", "description": "The zone the parcel is stored in."},
        {"name": "isPerishable", "type": "BOOL", "description": "Whether the parcel holds perishable goods."},
        {"name": "isFragile", "type": "BOOL", "description": "Whether the parcel is marked fragile."},
    ],
    "rules": [
        {"id": "RULEPARCEL01", "expression": "(=> isPerishable (= parcelZone COLD))"},
    ],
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


def _drop_workflow(bedrock, arn, workflow_id, ctx):
    """Wait for the workflow to settle, then delete it at its current updatedAt."""
    final = _poll(
        lambda: bedrock.get_automated_reasoning_policy_build_workflow(policyArn=arn, buildWorkflowId=workflow_id),
        lambda r: r["status"] in ("COMPLETED", "FAILED", "CANCELLED"),
        ctx,
        f"build workflow {workflow_id}",
    )
    bedrock.delete_automated_reasoning_policy_build_workflow(
        policyArn=arn, buildWorkflowId=workflow_id, lastUpdatedAt=final["updatedAt"]
    )


def _asset(bedrock, arn, workflow_id, asset_type):
    got = bedrock.get_automated_reasoning_policy_build_workflow_result_assets(
        policyArn=arn, buildWorkflowId=workflow_id, assetType=asset_type
    )
    assert got["policyArn"] == arn, f"{asset_type} answer names policy {got['policyArn']!r}, expected {arn!r}"
    assert got["buildWorkflowId"] == workflow_id, (
        f"{asset_type} answer names workflow {got['buildWorkflowId']!r}, expected {workflow_id!r}"
    )
    return got["buildWorkflowAssets"]


@tags("axis:happy-path", "cap:c4", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An import build's result assets carry the imported definition back and a quality report
    whose counts and unused-variable list follow from that definition."""
    bedrock = ctx.client("bedrock")
    created = bedrock.create_automated_reasoning_policy(
        name=ctx.unique_name("sim2real-arassets-"),
        description="sim2real import build assets",
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    arn = created["policyArn"]
    ctx.on_cleanup(_teardown(
        lambda: bedrock.delete_automated_reasoning_policy(policyArn=arn, force=True), "ResourceNotFoundException"
    ))
    assert _ARN.match(arn), f"policy ARN {arn!r} does not have the documented form"

    started = bedrock.start_automated_reasoning_policy_build_workflow(
        policyArn=arn, buildWorkflowType="IMPORT_POLICY", sourceContent={"policyDefinition": _IMPORTED}
    )
    workflow_id = started["buildWorkflowId"]
    ctx.on_cleanup(_teardown(lambda: _drop_workflow(bedrock, arn, workflow_id, ctx), "ResourceNotFoundException"))
    assert _WORKFLOW_ID.match(workflow_id), f"build workflow id {workflow_id!r} does not have the documented form"

    final = _poll(
        lambda: bedrock.get_automated_reasoning_policy_build_workflow(policyArn=arn, buildWorkflowId=workflow_id),
        lambda r: r["status"] in ("COMPLETED", "FAILED", "CANCELLED"),
        ctx,
        f"build workflow {workflow_id}",
    )
    assert final["status"] == "COMPLETED", f"import build ended {final['status']!r}"

    manifest = _asset(bedrock, arn, workflow_id, "ASSET_MANIFEST")["assetManifest"]["entries"]
    listed = {entry["assetType"] for entry in manifest}
    assert {"POLICY_DEFINITION", "QUALITY_REPORT"} <= listed, f"manifest lists {sorted(listed)!r}"
    assert "POLICY_SCENARIOS" not in listed, f"an import build lists scenario assets: {sorted(listed)!r}"

    definition = _asset(bedrock, arn, workflow_id, "POLICY_DEFINITION")["policyDefinition"]
    # AWS returns rule expressions re-laid-out, so they are compared with whitespace collapsed.
    assert definition["types"] == _IMPORTED["types"], f"definition asset types {definition['types']!r}"
    got_vars = sorted((v["name"], v["type"], v["description"]) for v in definition["variables"])
    want_vars = sorted((v["name"], v["type"], v["description"]) for v in _IMPORTED["variables"])
    assert got_vars == want_vars, f"definition asset variables {got_vars!r}, expected {want_vars!r}"
    got_rules = [(r["id"], " ".join(r["expression"].split())) for r in definition["rules"]]
    assert got_rules == [("RULEPARCEL01", "(=> isPerishable (= parcelZone COLD))")], (
        f"definition asset rules {got_rules!r}"
    )
    # The natural-language form restates the rule in its own variable and value names.
    alternate = definition["rules"][0]["alternateExpression"]
    missing = [term for term in ("isPerishable", "parcelZone", "COLD") if term not in alternate]
    assert not missing, f"rule's natural-language form {alternate!r} omits {missing!r}"

    report = _asset(bedrock, arn, workflow_id, "QUALITY_REPORT")["qualityReport"]
    counts = (report["typeCount"], report["variableCount"], report["ruleCount"])
    assert counts == (1, 3, 1), f"quality report counts (types, variables, rules) are {counts!r}"
    assert report["unusedVariables"] == ["isFragile"], f"unused variables {report['unusedVariables']!r}"
    assert report["unusedTypes"] == [], f"unused types {report['unusedTypes']!r}"
    assert report["conflictingRules"] == [], f"conflicting rules {report['conflictingRules']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
