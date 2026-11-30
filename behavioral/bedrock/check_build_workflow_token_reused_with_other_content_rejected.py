"""build-workflow-token-reused-with-other-content-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "build-workflow-token-reused-with-other-content-rejected"
GROUP = "idempotency"
SERVICES = ["bedrock"]

_FIRST_TEXT = (
    b"A parking permit is valid for one calendar year. Residents may hold at most two "
    b"permits per household. A permit holder who moves away must return the permit "
    b"within fourteen days."
)
_SECOND_TEXT = _FIRST_TEXT + b" Visitors may park for up to three hours without a permit."
_SETTLED = frozenset({"COMPLETED", "FAILED", "CANCELLED"})


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises, quoting what came back."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _ingest(bedrock, policy_arn: str, token: str, text: bytes, doc_name: str) -> str:
    return bedrock.start_automated_reasoning_policy_build_workflow(
        policyArn=policy_arn,
        buildWorkflowType="INGEST_CONTENT",
        clientRequestToken=token,
        sourceContent={
            "workflowContent": {
                "documents": [
                    {"document": text, "documentContentType": "txt", "documentName": doc_name}
                ]
            }
        },
    )["buildWorkflowId"]


def _workflow_ids(bedrock, policy_arn: str) -> set[str]:
    ids: set[str] = set()
    kwargs = {"policyArn": policy_arn}
    while True:
        page = bedrock.list_automated_reasoning_policy_build_workflows(**kwargs)
        ids.update(w["buildWorkflowId"] for w in page["automatedReasoningPolicyBuildWorkflowSummaries"])
        if not page.get("nextToken"):
            return ids
        kwargs["nextToken"] = page["nextToken"]


def _listed(bedrock, policy_arn: str, expected: set[str], budget_s: float = 60.0) -> set[str]:
    """The policy's workflow ids, polled until they equal ``expected`` or the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        ids = _workflow_ids(bedrock, policy_arn)
        if ids == expected or time.monotonic() >= deadline:
            return ids
        time.sleep(2)


def _settle(bedrock, policy_arn: str, workflow_id: str, budget_s: float = 600.0) -> str:
    """Poll the workflow until it reaches a settled status, which is returned."""
    deadline = time.monotonic() + budget_s
    status = None
    while time.monotonic() < deadline:
        status = bedrock.get_automated_reasoning_policy_build_workflow(
            policyArn=policy_arn, buildWorkflowId=workflow_id
        )["status"]
        if status in _SETTLED:
            return status
        time.sleep(2)
    raise AssertionError(f"build workflow still {status!r} after {budget_s:.0f}s")


def _cancel_until_settled(bedrock, policy_arn: str, workflow_id: str) -> None:
    try:
        bedrock.cancel_automated_reasoning_policy_build_workflow(
            policyArn=policy_arn, buildWorkflowId=workflow_id
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    _settle(bedrock, policy_arn, workflow_id)


def _delete_policy(bedrock, policy_arn: str) -> None:
    try:
        bedrock.delete_automated_reasoning_policy(policyArn=policy_arn, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A build-workflow start that reuses a client token with different content is refused with
    ConflictException and starts nothing, while a replay of the original request returns its id.
    """
    bedrock = ctx.client("bedrock")
    policy_arn = bedrock.create_automated_reasoning_policy(
        name=ctx.unique_name("sim2real-arp-tok-"),
        tags=[{"key": "sim2real", "value": CHECK}],
    )["policyArn"]
    ctx.on_cleanup(lambda arn=policy_arn: _delete_policy(bedrock, arn))

    token = uuid.uuid4().hex
    first_id = _ingest(bedrock, policy_arn, token, _FIRST_TEXT, "permits.txt")
    ctx.on_cleanup(lambda wid=first_id: _cancel_until_settled(bedrock, policy_arn, wid))

    replay_id = _ingest(bedrock, policy_arn, token, _FIRST_TEXT, "permits.txt")
    assert replay_id == first_id, (
        f"replaying the identical request with its token named workflow {replay_id!r}, "
        f"not the one it started ({first_id!r})"
    )

    got = _refusal(
        lambda: _ingest(bedrock, policy_arn, token, _SECOND_TEXT, "permits-and-visitors.txt")
    )
    expected = (
        "ConflictException",
        "A different request was previously submitted with the same ClientRequestToken",
    )
    assert got == expected, f"reusing the token with other content gave {got!r}, expected {expected!r}"

    listed = _listed(bedrock, policy_arn, {first_id})
    assert listed == {first_id}, (
        f"after the refused start the policy lists {len(listed)} workflow(s); "
        f"expected only the one the token started"
    )

    # The same content under a fresh token is accepted once the first workflow has settled.
    _cancel_until_settled(bedrock, policy_arn, first_id)
    second_id = _ingest(
        bedrock, policy_arn, uuid.uuid4().hex, _SECOND_TEXT, "permits-and-visitors.txt"
    )
    ctx.on_cleanup(lambda wid=second_id: _cancel_until_settled(bedrock, policy_arn, wid))
    assert second_id != first_id, "a fresh token returned the first workflow's id"
    listed = _listed(bedrock, policy_arn, {first_id, second_id})
    assert listed == {first_id, second_id}, (
        f"after the fresh-token start the policy lists {len(listed)} workflow(s), expected 2"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
