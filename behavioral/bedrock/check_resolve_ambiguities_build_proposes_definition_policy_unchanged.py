"""resolve-ambiguities-build-proposes-definition-policy-unchanged."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resolve-ambiguities-build-proposes-definition-policy-unchanged"
GROUP = "build-workflow-assets"
SERVICES = ["bedrock"]

_TERMINAL = ("COMPLETED", "FAILED", "CANCELLED")

# Two loosely described variables that mean the same thing give the build something to resolve.
_DEFINITION = {
    "version": "1",
    "types": [],
    "variables": [
        {"name": "hasLibraryCard", "type": "BOOL", "description": "card"},
        {"name": "holdsMembership", "type": "BOOL", "description": "member"},
        {"name": "mayBorrowBooks", "type": "BOOL", "description": "Whether the patron may borrow books."},
    ],
    "rules": [
        {"id": "RULELIBRARY1", "expression": "(=> hasLibraryCard mayBorrowBooks)"},
        {"id": "RULELIBRARY2", "expression": "(=> holdsMembership mayBorrowBooks)"},
    ],
}


def _gone_ok(undo, *codes):
    """Run ``undo``; only the listed not-found codes count as already gone."""

    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _settle(bedrock, policy_arn, workflow_id, ctx):
    """The workflow's record once its status is terminal."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(60.0, (900.0 if left is None else left) - 90.0)
    while True:
        rec = bedrock.get_automated_reasoning_policy_build_workflow(
            policyArn=policy_arn, buildWorkflowId=workflow_id
        )
        if rec["status"] in _TERMINAL:
            return rec
        if time.monotonic() > deadline:
            raise AssertionError(f"build workflow still {rec['status']!r} at the deadline")
        time.sleep(2)


def _remove_workflow(bedrock, policy_arn, workflow_id, ctx):
    rec = _settle(bedrock, policy_arn, workflow_id, ctx)
    bedrock.delete_automated_reasoning_policy_build_workflow(
        policyArn=policy_arn, buildWorkflowId=workflow_id, lastUpdatedAt=rec["updatedAt"]
    )


def _shape(definition):
    """The definition's variables and rule ids, the parts a proposal leaves for review."""
    return (
        sorted((v["name"], v["type"]) for v in definition["variables"]),
        sorted(r["id"] for r in definition["rules"]),
    )


@tags("axis:happy-path", "cap:c4", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A completed RESOLVE_POLICY_AMBIGUITIES build serves a POLICY_DEFINITION asset that keeps the
    input's variables and rule ids and gives every rule a natural-language alternateExpression the
    input lacks, while the policy's stored definition and hash stay as they were until accepted.
    """
    bedrock = ctx.client("bedrock")
    made = bedrock.create_automated_reasoning_policy(
        name=ctx.unique_name("sim2real-arambig-"),
        description="sim2real ambiguity resolution",
        policyDefinition=_DEFINITION,
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    policy_arn = made["policyArn"]
    ctx.on_cleanup(_gone_ok(
        lambda: bedrock.delete_automated_reasoning_policy(policyArn=policy_arn, force=True),
        "ResourceNotFoundException",
    ))
    hash_before = bedrock.get_automated_reasoning_policy(policyArn=policy_arn)["definitionHash"]
    stored = bedrock.export_automated_reasoning_policy_version(policyArn=policy_arn)["policyDefinition"]
    assert _shape(stored) == _shape(_DEFINITION), f"the stored definition reads back as {_shape(stored)!r}"

    started = bedrock.start_automated_reasoning_policy_build_workflow(
        policyArn=policy_arn,
        buildWorkflowType="RESOLVE_POLICY_AMBIGUITIES",
        sourceContent={"policyDefinition": stored},
    )
    workflow_id = started["buildWorkflowId"]
    ctx.on_cleanup(_gone_ok(
        lambda: _remove_workflow(bedrock, policy_arn, workflow_id, ctx), "ResourceNotFoundException"
    ))
    assert started["policyArn"] == policy_arn, "the start answer names a different policy"

    final = _settle(bedrock, policy_arn, workflow_id, ctx)
    assert final["status"] == "COMPLETED", f"the ambiguity build ended {final['status']!r}"
    assert final["buildWorkflowType"] == "RESOLVE_POLICY_AMBIGUITIES", (
        f"the workflow record names type {final['buildWorkflowType']!r}"
    )

    manifest = bedrock.get_automated_reasoning_policy_build_workflow_result_assets(
        policyArn=policy_arn, buildWorkflowId=workflow_id, assetType="ASSET_MANIFEST"
    )["buildWorkflowAssets"]["assetManifest"]["entries"]
    kinds = sorted({e["assetType"] for e in manifest})
    assert "POLICY_DEFINITION" in kinds, f"the completed build's manifest lists {kinds!r}"

    got = bedrock.get_automated_reasoning_policy_build_workflow_result_assets(
        policyArn=policy_arn, buildWorkflowId=workflow_id, assetType="POLICY_DEFINITION"
    )
    assert got["buildWorkflowId"] == workflow_id, "the asset answer names a different workflow"
    proposal = got["buildWorkflowAssets"]["policyDefinition"]
    assert _shape(proposal) == _shape(_DEFINITION), f"the proposal's variables and rule ids are {_shape(proposal)!r}"
    for rule in proposal["rules"]:
        prose = rule.get("alternateExpression") or ""
        named = [v["name"] for v in _DEFINITION["variables"] if v["name"] in rule["expression"]]
        missing = [n for n in named if n not in prose]
        assert prose and not missing, (
            f"proposed rule {rule['id']!r} has alternateExpression {prose!r}, which omits {missing!r}"
        )

    hash_after = bedrock.get_automated_reasoning_policy(policyArn=policy_arn)["definitionHash"]
    assert hash_after == hash_before, "the policy's definitionHash changed though no proposal was accepted"
    still = bedrock.export_automated_reasoning_policy_version(policyArn=policy_arn)["policyDefinition"]
    descs = sorted((v["name"], v["description"]) for v in still["variables"])
    want = sorted((v["name"], v["description"]) for v in _DEFINITION["variables"])
    assert descs == want, f"the stored variables after the build are {descs!r}, expected {want!r}"
    assert _shape(still) == _shape(_DEFINITION), f"the stored definition became {_shape(still)!r}"
    annotated = [r["id"] for r in still["rules"] if r.get("alternateExpression")]
    assert not annotated, f"stored rules gained the proposal's alternateExpression: {annotated!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
