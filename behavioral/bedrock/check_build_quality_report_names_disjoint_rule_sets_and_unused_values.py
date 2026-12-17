"""build-quality-report-names-disjoint-rule-sets-and-unused-values."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "build-quality-report-names-disjoint-rule-sets-and-unused-values"
GROUP = "build-workflow-assets"
SERVICES = ["bedrock"]

# Two rules over disjoint variables, a type no variable uses, and type values no rule names.
_DEFINITION = {
    "version": "1",
    "types": [
        {
            "name": "Beverage",
            "description": "The drink a cafe order contains.",
            "values": [
                {"value": "TEA", "description": "A pot of tea."},
                {"value": "COFFEE", "description": "A cup of coffee."},
                {"value": "JUICE", "description": "A glass of juice."},
            ],
        },
        {
            "name": "Lane",
            "description": "The queue an order waits in.",
            "values": [
                {"value": "EXPRESS", "description": "The short queue."},
                {"value": "STANDARD", "description": "The regular queue."},
            ],
        },
    ],
    "variables": [
        {"name": "drink", "type": "Beverage", "description": "The drink that was ordered."},
        {"name": "servedHot", "type": "BOOL", "description": "Whether the drink is served hot."},
        {"name": "orderTotal", "type": "INT", "description": "The order total in whole dollars."},
        {"name": "getsDiscount", "type": "BOOL", "description": "Whether a discount applies."},
    ],
    "rules": [
        {"id": "RULEDRINK001", "expression": "(=> (= drink TEA) servedHot)"},
        {"id": "RULEPRICE001", "expression": "(=> (> orderTotal 50) getsDiscount)"},
    ],
}


def _until(ctx, read, done, what):
    left = ctx.time_left()
    budget = max(30.0, (240.0 if left is None else left) - 60.0)
    deadline = time.monotonic() + budget
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle within {budget:.0f}s; last read {seen!r}")
        time.sleep(2)


def _ignore_missing(undo):
    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return go


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The QUALITY_REPORT asset of an import build is derived from the definition: it groups rules
    sharing no variable into separate disjoint sets and names unused types and type values.
    """
    br = ctx.client("bedrock")
    policy = br.create_automated_reasoning_policy(
        name=ctx.unique_name("sim2real-arquality-"),
        tags=[{"key": "sim2real", "value": CHECK}],
    )["policyArn"]
    ctx.on_cleanup(_ignore_missing(
        lambda: br.delete_automated_reasoning_policy(policyArn=policy, force=True)
    ))

    wf = br.start_automated_reasoning_policy_build_workflow(
        policyArn=policy,
        buildWorkflowType="IMPORT_POLICY",
        sourceContent={"policyDefinition": _DEFINITION},
    )["buildWorkflowId"]

    def read_wf():
        return br.get_automated_reasoning_policy_build_workflow(policyArn=policy, buildWorkflowId=wf)

    def settled(r):
        return r["status"] in ("COMPLETED", "FAILED", "CANCELLED")

    def drop_wf():
        last = _until(ctx, read_wf, settled, "the build workflow")
        br.delete_automated_reasoning_policy_build_workflow(
            policyArn=policy, buildWorkflowId=wf, lastUpdatedAt=last["updatedAt"]
        )

    ctx.on_cleanup(_ignore_missing(drop_wf))
    final = _until(ctx, read_wf, settled, "the build workflow")
    assert final["status"] == "COMPLETED", f"the import build ended {final['status']!r}"

    got = br.get_automated_reasoning_policy_build_workflow_result_assets(
        policyArn=policy, buildWorkflowId=wf, assetType="QUALITY_REPORT"
    )
    report = got["buildWorkflowAssets"]["qualityReport"]
    counts = (report["typeCount"], report["variableCount"], report["ruleCount"])
    assert counts == (2, 4, 2), f"(types, variables, rules) counted as {counts!r}, expected (2, 4, 2)"
    assert report["unusedTypes"] == ["Lane"], f"unused types were {report['unusedTypes']!r}"
    unused_values = {(p["typeName"], p["valueName"]) for p in report["unusedTypeValues"]}
    assert unused_values == {("Beverage", "COFFEE"), ("Beverage", "JUICE")}, (
        f"unused type values were {sorted(unused_values)!r}"
    )
    assert report["unusedVariables"] == [], f"unused variables were {report['unusedVariables']!r}"
    assert report["conflictingRules"] == [], f"conflicting rules were {report['conflictingRules']!r}"
    groups = {
        (frozenset(s["rules"]), frozenset(s["variables"])) for s in report["disjointRuleSets"]
    }
    want = {
        (frozenset({"RULEDRINK001"}), frozenset({"drink", "servedHot"})),
        (frozenset({"RULEPRICE001"}), frozenset({"orderTotal", "getsDiscount"})),
    }
    assert groups == want, f"disjoint rule sets were {report['disjointRuleSets']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
