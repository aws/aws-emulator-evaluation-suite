"""ingest-content-composes-into-supplied-definition."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ingest-content-composes-into-supplied-definition"
GROUP = "build-workflow-ingest"
SERVICES = ["bedrock"]

_STARTING = {
    "version": "1.0",
    "types": [{
        "name": "MembershipTier",
        "description": "The kind of library card a borrower holds.",
        "values": [
            {"value": "STUDENT", "description": "A card issued to an enrolled student."},
            {"value": "FACULTY", "description": "A card issued to a teaching staff member."},
        ],
    }],
    "variables": [
        {"name": "borrowerTier", "type": "MembershipTier", "description": "The borrower's card tier."},
        {"name": "loanPeriodDays", "type": "INT", "description": "How many days a loan lasts."},
    ],
    "rules": [
        {"id": "LIBLOAN00001", "expression": "(=> (= borrowerTier STUDENT) (<= loanPeriodDays 14))"},
    ],
}

_DOCUMENT = (
    b"Library Overdue Rules\n\n"
    b"1. A borrower who has any overdue item may not check out another item.\n"
    b"2. An item is overdue when it has been on loan for more than its loan period.\n"
    b"3. Faculty borrowers may keep an item for up to 60 days.\n"
)
_FINISHED = ("COMPLETED", "FAILED", "CANCELLED")


def _teardown(undo, *not_found):
    """A cleanup whose failed delete raises; only the named codes mean already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _settle(bedrock, arn, workflow_id, ctx):
    """Poll the build workflow to a terminal status within the check's remaining time."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(60.0, (1500.0 if left is None else left) - 90.0)
    while True:
        seen = bedrock.get_automated_reasoning_policy_build_workflow(
            policyArn=arn, buildWorkflowId=workflow_id
        )
        if seen["status"] in _FINISHED:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"build workflow stayed {seen['status']!r} past the check's time")
        time.sleep(2)


def _discard(bedrock, arn, workflow_id, ctx):
    """Delete the settled build workflow at its current updatedAt."""
    settled = _settle(bedrock, arn, workflow_id, ctx)
    bedrock.delete_automated_reasoning_policy_build_workflow(
        policyArn=arn, buildWorkflowId=workflow_id, lastUpdatedAt=settled["updatedAt"]
    )


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """INGEST_CONTENT given a starting definition beside a document keeps that definition's types,
    variables and rule, and adds what it extracts from the document on top of them.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/create-automated-reasoning-policy.html
    """
    bedrock = ctx.client("bedrock")
    policy = bedrock.create_automated_reasoning_policy(
        name=ctx.unique_name("sim2real-arcompose-"),
        description="sim2real ingest composed into a starting definition",
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    arn = policy["policyArn"]
    ctx.on_cleanup(_teardown(
        lambda: bedrock.delete_automated_reasoning_policy(policyArn=arn, force=True),
        "ResourceNotFoundException",
    ))

    started = bedrock.start_automated_reasoning_policy_build_workflow(
        policyArn=arn,
        buildWorkflowType="INGEST_CONTENT",
        sourceContent={
            "policyDefinition": _STARTING,
            "workflowContent": {"documents": [{
                "document": _DOCUMENT,
                "documentContentType": "txt",
                "documentName": "library-overdue.txt",
                "documentDescription": "When a library borrower may check out items.",
            }]},
        },
    )
    workflow_id = started["buildWorkflowId"]
    ctx.on_cleanup(_teardown(lambda: _discard(bedrock, arn, workflow_id, ctx), "ResourceNotFoundException"))

    final = _settle(bedrock, arn, workflow_id, ctx)
    assert final["status"] == "COMPLETED", f"the ingest build ended {final['status']!r}, not COMPLETED"

    built = bedrock.get_automated_reasoning_policy_build_workflow_result_assets(
        policyArn=arn, buildWorkflowId=workflow_id, assetType="POLICY_DEFINITION"
    )["buildWorkflowAssets"]["policyDefinition"]

    types = {t["name"]: t for t in built["types"]}
    for want in _STARTING["types"]:
        kept = types.get(want["name"])
        assert kept is not None, f"starting type {want['name']!r} was dropped; built types {sorted(types)!r}"
        assert kept["description"] == want["description"], (
            f"type {want['name']!r} description became {kept['description']!r}, not {want['description']!r}"
        )
        values = {v["value"]: v.get("description") for v in kept["values"]}
        for value in want["values"]:
            assert values.get(value["value"]) == value["description"], (
                f"type value {value['value']!r} kept as {values.get(value['value'])!r}, "
                f"not {value['description']!r}; built values {values!r}"
            )

    variables = {v["name"]: v for v in built["variables"]}
    for want in _STARTING["variables"]:
        kept = variables.get(want["name"])
        assert kept is not None, (
            f"starting variable {want['name']!r} was dropped; built variables {sorted(variables)!r}"
        )
        assert (kept["type"], kept["description"]) == (want["type"], want["description"]), (
            f"variable {want['name']!r} kept as ({kept['type']!r}, {kept['description']!r}), "
            f"not ({want['type']!r}, {want['description']!r})"
        )

    rules = {r["id"]: " ".join(r["expression"].split()) for r in built["rules"]}
    for want in _STARTING["rules"]:
        expected = " ".join(want["expression"].split())
        assert rules.get(want["id"]) == expected, (
            f"starting rule {want['id']!r} kept as {rules.get(want['id'])!r}, not {expected!r}"
        )

    # The document is about overdue items: what the build adds must carry that concept and use it.
    starting_vars = {v["name"] for v in _STARTING["variables"]}
    overdue_vars = {
        name for name, v in variables.items()
        if name not in starting_vars and "overdue" in f"{name} {v.get('description', '')}".lower()
    }
    assert overdue_vars, (
        f"no added variable carries the document's overdue concept; built variables {sorted(variables)!r}"
    )
    starting_ids = {r["id"] for r in _STARTING["rules"]}
    added_rules = {i: e for i, e in rules.items() if i not in starting_ids}
    using = [i for i, e in added_rules.items() if overdue_vars & set(re.findall(r"[A-Za-z_][\w.]*", e))]
    assert using, f"no added rule uses an overdue variable {sorted(overdue_vars)!r}; added rules {added_rules!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
