"""annotation-update-replaces-pending-set."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "annotation-update-replaces-pending-set"
GROUP = "build-workflow-annotations"
SERVICES = ["bedrock"]

_ARN = re.compile(r"^arn:aws(-[^:]+)?:bedrock:[a-z0-9-]{1,20}:[0-9]{12}:automated-reasoning-policy/[a-z0-9]{12}$")
_WORKFLOW_ID = re.compile(r"^[a-f0-9]{8}-?[a-f0-9]{4}-?4[a-f0-9]{3}-?[89ab][a-f0-9]{3}-?[a-f0-9]{12}$")
_HASH = re.compile(r"^[0-9a-z]{128}$")

_BASE = {
    "version": "1",
    "types": [],
    "variables": [
        {"name": "hasTicket", "type": "BOOL", "description": "Whether the rider bought a ticket."},
        {"name": "mayBoard", "type": "BOOL", "description": "Whether the rider may board the train."},
    ],
    "rules": [{"id": "RULETICKET01", "expression": "(=> mayBoard hasTicket)"}],
}

_PENDING = [
    {"addVariable": {"name": "isChild", "type": "BOOL", "description": "Whether the rider is under twelve."}},
    {"addRule": {"expression": "(=> isChild mayBoard)"}},
]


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


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateAutomatedReasoningPolicyAnnotations replaces a build's pending annotation set, moves its
    hash, and leaves the policy definition untouched; clearing the set restores the empty-set hash."""
    bedrock = ctx.client("bedrock")
    arn = bedrock.create_automated_reasoning_policy(
        name=ctx.unique_name("sim2real-arannot-"),
        policyDefinition=_BASE,
        tags=[{"key": "sim2real", "value": CHECK}],
    )["policyArn"]
    ctx.on_cleanup(_teardown(
        lambda: bedrock.delete_automated_reasoning_policy(policyArn=arn, force=True), "ResourceNotFoundException"
    ))
    assert _ARN.match(arn), f"policy ARN {arn!r} does not have the documented form"
    before = bedrock.get_automated_reasoning_policy(policyArn=arn)

    workflow_id = bedrock.start_automated_reasoning_policy_build_workflow(
        policyArn=arn, buildWorkflowType="IMPORT_POLICY", sourceContent={"policyDefinition": _BASE}
    )["buildWorkflowId"]
    ctx.on_cleanup(_teardown(lambda: _drop_workflow(bedrock, arn, workflow_id, ctx), "ResourceNotFoundException"))
    assert _WORKFLOW_ID.match(workflow_id), f"build workflow id {workflow_id!r} does not have the documented form"
    status = _settled(bedrock, arn, workflow_id, ctx)["status"]
    assert status == "COMPLETED", f"import build ended {status!r}"

    empty = bedrock.get_automated_reasoning_policy_annotations(policyArn=arn, buildWorkflowId=workflow_id)
    assert empty["annotations"] == [], f"a fresh build carries annotations {empty['annotations']!r}"
    assert _HASH.match(empty["annotationSetHash"]), f"annotation hash {empty['annotationSetHash']!r}"

    updated = bedrock.update_automated_reasoning_policy_annotations(
        policyArn=arn,
        buildWorkflowId=workflow_id,
        annotations=_PENDING,
        lastUpdatedAnnotationSetHash=empty["annotationSetHash"],
    )
    assert updated["policyArn"] == arn, f"update names policy {updated['policyArn']!r}, expected {arn!r}"
    assert updated["buildWorkflowId"] == workflow_id, f"update names workflow {updated['buildWorkflowId']!r}"
    assert _HASH.match(updated["annotationSetHash"]), f"new annotation hash {updated['annotationSetHash']!r}"
    assert updated["annotationSetHash"] != empty["annotationSetHash"], "the hash did not move with the set"

    pending = bedrock.get_automated_reasoning_policy_annotations(policyArn=arn, buildWorkflowId=workflow_id)
    # The stored order is not documented, so the set is compared unordered.
    assert sorted(map(repr, pending["annotations"])) == sorted(map(repr, _PENDING)), (
        f"stored annotations {pending['annotations']!r}"
    )
    assert pending["annotationSetHash"] == updated["annotationSetHash"], (
        f"read hash {pending['annotationSetHash']!r} differs from the one the update returned"
    )
    assert pending["updatedAt"] == updated["updatedAt"], (
        f"read updatedAt {pending['updatedAt']!r} differs from the update's {updated['updatedAt']!r}"
    )

    after = bedrock.get_automated_reasoning_policy(policyArn=arn)
    assert after["definitionHash"] == before["definitionHash"], "pending annotations changed the policy definition"

    cleared = bedrock.update_automated_reasoning_policy_annotations(
        policyArn=arn,
        buildWorkflowId=workflow_id,
        annotations=[],
        lastUpdatedAnnotationSetHash=updated["annotationSetHash"],
    )
    final = bedrock.get_automated_reasoning_policy_annotations(policyArn=arn, buildWorkflowId=workflow_id)
    assert final["annotations"] == [], f"clearing left annotations {final['annotations']!r}"
    assert cleared["annotationSetHash"] == final["annotationSetHash"] == empty["annotationSetHash"], (
        "an emptied set should hash as the empty set did: "
        f"update {cleared['annotationSetHash']!r}, read {final['annotationSetHash']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
