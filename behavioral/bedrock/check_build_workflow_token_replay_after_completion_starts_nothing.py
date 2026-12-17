"""build-workflow-token-replay-after-completion-starts-nothing."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "build-workflow-token-replay-after-completion-starts-nothing"
GROUP = "idempotency"
SERVICES = ["bedrock"]

_RULES = (
    b"A library card lets its holder borrow at most five books at a time. A borrowed book "
    b"is due back twenty one days after checkout. A holder with an overdue book may not "
    b"borrow another book until the overdue book is returned."
)
_SETTLED = frozenset({"COMPLETED", "FAILED", "CANCELLED"})


def _budget_s(ctx, cap_s: float) -> float:
    """A wait bound inside the check's remaining time, leaving room for cleanup."""
    left = ctx.time_left()
    return cap_s if left is None else max(30.0, min(cap_s, left - 120.0))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _start(bedrock, policy_arn: str, token: str) -> dict:
    return bedrock.start_automated_reasoning_policy_build_workflow(
        policyArn=policy_arn,
        buildWorkflowType="INGEST_CONTENT",
        clientRequestToken=token,
        sourceContent={
            "workflowContent": {
                "documents": [
                    {
                        "document": _RULES,
                        "documentContentType": "txt",
                        "documentName": "lending-rules.txt",
                    }
                ]
            }
        },
    )


def _read(bedrock, policy_arn: str, workflow_id: str) -> dict:
    return bedrock.get_automated_reasoning_policy_build_workflow(
        policyArn=policy_arn, buildWorkflowId=workflow_id
    )


def _settled(bedrock, policy_arn: str, workflow_id: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    status = None
    while time.monotonic() < deadline:
        current = _read(bedrock, policy_arn, workflow_id)
        status = current["status"]
        if status in _SETTLED:
            return current
        time.sleep(2)
    raise AssertionError(f"build workflow still {status!r} after {budget_s:.0f}s")


def _stop(bedrock, policy_arn: str, workflow_id: str) -> None:
    """Cancel the workflow (a no-op once it has completed) and wait until it has settled."""
    try:
        bedrock.cancel_automated_reasoning_policy_build_workflow(
            policyArn=policy_arn, buildWorkflowId=workflow_id
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    _settled(bedrock, policy_arn, workflow_id, 300.0)


def _workflow_ids(bedrock, policy_arn: str) -> list[str]:
    ids: list[str] = []
    kwargs = {"policyArn": policy_arn}
    while True:
        page = bedrock.list_automated_reasoning_policy_build_workflows(**kwargs)
        ids.extend(w["buildWorkflowId"] for w in page["automatedReasoningPolicyBuildWorkflowSummaries"])
        token = page.get("nextToken")
        if not token:
            return ids
        kwargs["nextToken"] = token


def _listings(bedrock, policy_arn: str, reads: int = 6, gap_s: float = 5.0) -> list[list[str]]:
    """The policy's workflow ids read ``reads`` times ``gap_s`` apart, so a late-listed workflow shows."""
    seen = []
    for i in range(reads):
        if i:
            time.sleep(gap_s)
        seen.append(sorted(_workflow_ids(bedrock, policy_arn)))
    return seen


@tags("axis:happy-path", "cap:c4", "plane:control")
def run(ctx) -> None:
    """Replaying a build-workflow start with its client token after that workflow has completed
    returns the same workflow id and starts no second workflow; the completed one is unchanged.
    """
    bedrock = ctx.client("bedrock")
    policy_arn = bedrock.create_automated_reasoning_policy(
        name=ctx.unique_name("sim2real-arp-replay-"),
        tags=[{"key": "sim2real", "value": CHECK}],
    )["policyArn"]
    ctx.on_cleanup(
        _teardown(
            lambda arn=policy_arn: bedrock.delete_automated_reasoning_policy(policyArn=arn, force=True),
            "ResourceNotFoundException",
        )
    )

    token = uuid.uuid4().hex
    first = _start(bedrock, policy_arn, token)
    workflow_id = first["buildWorkflowId"]
    ctx.on_cleanup(lambda wid=workflow_id: _stop(bedrock, policy_arn, wid))

    done = _settled(bedrock, policy_arn, workflow_id, _budget_s(ctx, 900.0))
    assert done["status"] == "COMPLETED", (
        f"ingesting a short rule text ended {done['status']!r}, expected COMPLETED"
    )

    replay = _start(bedrock, policy_arn, token)
    assert replay["buildWorkflowId"] == workflow_id, (
        f"the replayed start named workflow {replay['buildWorkflowId']!r}, "
        f"not the completed one {workflow_id!r}"
    )
    assert replay["policyArn"] == policy_arn, "the replayed start answered for another policy"

    for n, listed in enumerate(_listings(bedrock, policy_arn), start=1):
        assert listed == [workflow_id], (
            f"read {n} after the replay lists {len(listed)} workflow(s); expected only the completed one"
        )

    after = _read(bedrock, policy_arn, workflow_id)
    assert (after["status"], after["updatedAt"]) == (done["status"], done["updatedAt"]), (
        f"the replay touched the completed workflow: status {after['status']!r}, "
        f"updatedAt {after['updatedAt']!r} vs {done['updatedAt']!r} at completion"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
