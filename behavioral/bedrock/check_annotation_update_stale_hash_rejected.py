"""annotation-update-stale-hash-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "annotation-update-stale-hash-rejected"
GROUP = "build-workflow-annotations"
SERVICES = ["bedrock"]

_ARN = re.compile(r"^arn:aws(-[^:]+)?:bedrock:[a-z0-9-]{1,20}:[0-9]{12}:automated-reasoning-policy/[a-z0-9]{12}$")
_WORKFLOW_ID = re.compile(r"^[a-f0-9]{8}-?[a-f0-9]{4}-?4[a-f0-9]{3}-?[89ab][a-f0-9]{3}-?[a-f0-9]{12}$")
_BASE = {
    "version": "1",
    "types": [],
    "variables": [
        {"name": "isMember", "type": "BOOL", "description": "Whether the guest holds a library card."},
        {"name": "mayBorrow", "type": "BOOL", "description": "Whether the guest may borrow a book."},
    ],
    "rules": [{"id": "RULEBORROW01", "expression": "(=> mayBorrow isMember)"}],
}

_FIRST = [{"addRule": {"expression": "(=> isMember mayBorrow)"}}]
_SECOND = [
    {"addVariable": {"name": "hasFines", "type": "BOOL", "description": "Whether the guest owes overdue fines."}}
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


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An annotation update quoting a superseded set hash is refused with ConflictException and changes
    nothing; the same update quoting the current hash is accepted."""
    bedrock = ctx.client("bedrock")
    arn = bedrock.create_automated_reasoning_policy(
        name=ctx.unique_name("sim2real-arstale-"),
        policyDefinition=_BASE,
        tags=[{"key": "sim2real", "value": CHECK}],
    )["policyArn"]
    ctx.on_cleanup(_teardown(
        lambda: bedrock.delete_automated_reasoning_policy(policyArn=arn, force=True), "ResourceNotFoundException"
    ))
    assert _ARN.match(arn), f"policy ARN {arn!r} does not have the documented form"
    workflow_id = bedrock.start_automated_reasoning_policy_build_workflow(
        policyArn=arn, buildWorkflowType="IMPORT_POLICY", sourceContent={"policyDefinition": _BASE}
    )["buildWorkflowId"]
    ctx.on_cleanup(_teardown(lambda: _drop_workflow(bedrock, arn, workflow_id, ctx), "ResourceNotFoundException"))
    assert _WORKFLOW_ID.match(workflow_id), f"build workflow id {workflow_id!r} does not have the documented form"
    status = _settled(bedrock, arn, workflow_id, ctx)["status"]
    assert status == "COMPLETED", f"import build ended {status!r}"

    original = bedrock.get_automated_reasoning_policy_annotations(policyArn=arn, buildWorkflowId=workflow_id)
    stale_hash = original["annotationSetHash"]
    first = bedrock.update_automated_reasoning_policy_annotations(
        policyArn=arn, buildWorkflowId=workflow_id, annotations=_FIRST, lastUpdatedAnnotationSetHash=stale_hash
    )
    current_hash = first["annotationSetHash"]

    got = _refusal(lambda: bedrock.update_automated_reasoning_policy_annotations(
        policyArn=arn, buildWorkflowId=workflow_id, annotations=_SECOND, lastUpdatedAnnotationSetHash=stale_hash
    ))
    assert got == (
        "ConflictException",
        "Conflict with updating annotations: The expected annotation set hash is different from existing one.",
    ), f"stale-hash update answered {got!r}"

    held = bedrock.get_automated_reasoning_policy_annotations(policyArn=arn, buildWorkflowId=workflow_id)
    assert held["annotations"] == _FIRST, f"the refused update still changed the set: {held['annotations']!r}"
    assert held["annotationSetHash"] == current_hash, (
        f"the refused update moved the hash to {held['annotationSetHash']!r}"
    )

    accepted = bedrock.update_automated_reasoning_policy_annotations(
        policyArn=arn, buildWorkflowId=workflow_id, annotations=_SECOND, lastUpdatedAnnotationSetHash=current_hash
    )
    now = bedrock.get_automated_reasoning_policy_annotations(policyArn=arn, buildWorkflowId=workflow_id)
    assert now["annotations"] == _SECOND, f"the current-hash update stored {now['annotations']!r}"
    assert now["annotationSetHash"] == accepted["annotationSetHash"] != current_hash, (
        f"hash after the accepted update is {now['annotationSetHash']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
