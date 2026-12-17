"""quality-report-names-unused-types-values-and-disjoint-rule-sets."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "quality-report-names-unused-types-values-and-disjoint-rule-sets"
GROUP = "build-workflow-assets"
SERVICES = ["bedrock"]

# Two rules over disjoint variables, a type no variable uses, and type values no rule names.
_DEFINITION = {
    "version": "1",
    "types": [
        {
            "name": "LoyaltyTier",
            "description": "A shopper's loyalty tier.",
            "values": [
                {"value": "PLATINUM", "description": "The top tier."},
                {"value": "STANDARD", "description": "The entry tier."},
                {"value": "LAPSED", "description": "A tier with no recent orders."},
            ],
        },
        {
            "name": "WrapStyle",
            "description": "A gift wrap style.",
            "values": [
                {"value": "RIBBON", "description": "Wrapped with a ribbon."},
                {"value": "PLAIN", "description": "Wrapped in plain paper."},
            ],
        },
    ],
    "variables": [
        {"name": "shopperTier", "type": "LoyaltyTier", "description": "The shopper's loyalty tier."},
        {"name": "getsLounge", "type": "BOOL", "description": "Whether the shopper may use the lounge."},
        {"name": "isOversize", "type": "BOOL", "description": "Whether the parcel is oversize."},
        {"name": "needsFreight", "type": "BOOL", "description": "Whether the parcel ships by freight."},
    ],
    "rules": [
        {"id": "RULELOUNGE01", "expression": "(=> (= shopperTier PLATINUM) getsLounge)"},
        {"id": "RULEFREIGHT1", "expression": "(=> isOversize needsFreight)"},
    ],
}

_TERMINAL = ("COMPLETED", "FAILED", "CANCELLED")


def _settle(bedrock, arn, workflow_id, ctx):
    """Poll the build workflow until it reaches a terminal status and return that read."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(30.0, (300.0 if left is None else left) - 60.0)
    while True:
        seen = bedrock.get_automated_reasoning_policy_build_workflow(policyArn=arn, buildWorkflowId=workflow_id)
        if seen["status"] in _TERMINAL:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"build workflow stayed {seen['status']!r} past its deadline")
        time.sleep(2)


def _ignoring_absent(undo):
    """Run undo(); a resource already gone (ResourceNotFoundException) needs nothing."""
    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return go


def _drop_build(bedrock, arn, workflow_id, ctx):
    final = _settle(bedrock, arn, workflow_id, ctx)
    bedrock.delete_automated_reasoning_policy_build_workflow(
        policyArn=arn, buildWorkflowId=workflow_id, lastUpdatedAt=final["updatedAt"]
    )


@tags("axis:happy-path", "cap:c4", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The QUALITY_REPORT asset of an import build derives from the definition: it names the type no
    variable uses, the type values no rule mentions, and one disjoint set per independent rule.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_AutomatedReasoningPolicyDefinitionQualityReport.html
    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_GetAutomatedReasoningPolicyBuildWorkflowResultAssets.html
    """
    bedrock = ctx.client("bedrock")
    created = bedrock.create_automated_reasoning_policy(
        name=ctx.unique_name("sim2real-arquality-"),
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    arn = created["policyArn"]
    ctx.on_cleanup(_ignoring_absent(lambda a=arn: bedrock.delete_automated_reasoning_policy(policyArn=a, force=True)))
    arn_shape = rf"^arn:aws(-[^:]+)?:bedrock:{re.escape(ctx.region)}:[0-9]{{12}}:automated-reasoning-policy/[a-z0-9]{{12}}$"
    assert re.fullmatch(arn_shape, arn), "created policy ARN is not an unversioned policy ARN of this Region"

    workflow_id = bedrock.start_automated_reasoning_policy_build_workflow(
        policyArn=arn, buildWorkflowType="IMPORT_POLICY", sourceContent={"policyDefinition": _DEFINITION}
    )["buildWorkflowId"]
    ctx.on_cleanup(_ignoring_absent(lambda w=workflow_id: _drop_build(bedrock, arn, w, ctx)))
    uuid_shape = r"^[a-f0-9]{8}-?[a-f0-9]{4}-?4[a-f0-9]{3}-?[89ab][a-f0-9]{3}-?[a-f0-9]{12}$"
    assert re.fullmatch(uuid_shape, workflow_id), f"build workflow id {workflow_id!r} is not a UUID"

    final = _settle(bedrock, arn, workflow_id, ctx)
    assert final["status"] == "COMPLETED", f"import build ended {final['status']!r}, expected 'COMPLETED'"

    got = bedrock.get_automated_reasoning_policy_build_workflow_result_assets(
        policyArn=arn, buildWorkflowId=workflow_id, assetType="QUALITY_REPORT"
    )
    assert (got["policyArn"], got["buildWorkflowId"]) == (arn, workflow_id), (
        "quality report answer names a different policy or workflow than the one asked for"
    )
    report = got["buildWorkflowAssets"]["qualityReport"]

    counts = (report["typeCount"], report["variableCount"], report["ruleCount"])
    want_counts = (len(_DEFINITION["types"]), len(_DEFINITION["variables"]), len(_DEFINITION["rules"]))
    assert counts == want_counts, f"(types, variables, rules) counted {counts!r}, expected {want_counts!r}"
    assert report["unusedTypes"] == ["WrapStyle"], f"unusedTypes {report['unusedTypes']!r}, expected ['WrapStyle']"
    assert report["unusedVariables"] == [], f"unusedVariables {report['unusedVariables']!r}, expected []"

    unused_values = sorted((p["typeName"], p["valueName"]) for p in report["unusedTypeValues"])
    want_values = [("LoyaltyTier", "LAPSED"), ("LoyaltyTier", "STANDARD")]
    assert unused_values == want_values, f"unusedTypeValues {unused_values!r}, expected {want_values!r}"

    disjoint = sorted((sorted(s["rules"]), sorted(s["variables"])) for s in report["disjointRuleSets"])
    want_disjoint = [
        (["RULEFREIGHT1"], ["isOversize", "needsFreight"]),
        (["RULELOUNGE01"], ["getsLounge", "shopperTier"]),
    ]
    assert disjoint == want_disjoint, f"disjointRuleSets {disjoint!r}, expected {want_disjoint!r}"
    assert report["conflictingRules"] == [], f"conflictingRules {report['conflictingRules']!r}, expected []"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
