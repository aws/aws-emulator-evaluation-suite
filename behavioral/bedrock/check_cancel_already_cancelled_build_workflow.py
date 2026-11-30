"""cancel-already-cancelled-build-workflow."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-already-cancelled-build-workflow"
GROUP = "automated-reasoning"
SERVICES = ["bedrock"]

_ENDED = {"COMPLETED", "FAILED", "CANCELLED"}

_RULES_TEXT = (
    "Library members may borrow at most five books at once. A borrowed book is due back "
    "after 21 days. Members with an overdue book cannot borrow another one."
)


def _budget_s(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _status_until_ended(bedrock, policy_arn: str, build_id: str, timeout_s: float) -> dict:
    """Poll the build workflow until it ends; raise at the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        wf = bedrock.get_automated_reasoning_policy_build_workflow(
            policyArn=policy_arn, buildWorkflowId=build_id
        )
        if wf["status"] in _ENDED:
            return wf
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"build workflow still {wf['status']!r} after {timeout_s:.0f}s"
            )
        time.sleep(2.0)


def _end_build(bedrock, policy_arn: str, build_id: str) -> None:
    """Cancel the build workflow if it still runs and wait until it has ended."""
    wf = bedrock.get_automated_reasoning_policy_build_workflow(
        policyArn=policy_arn, buildWorkflowId=build_id
    )
    if wf["status"] not in _ENDED:
        try:
            bedrock.cancel_automated_reasoning_policy_build_workflow(
                policyArn=policy_arn, buildWorkflowId=build_id
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    _status_until_ended(bedrock, policy_arn, build_id, 600.0)


def _remove_policy(bedrock, policy_arn: str) -> None:
    delay = 2.0
    for attempt in range(10):
        try:
            bedrock.delete_automated_reasoning_policy(policyArn=policy_arn, force=True)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Once a cancelled build workflow has ended, cancelling it again is accepted and changes
    nothing: the workflow keeps its terminal status and its last update time.
    """
    bedrock = ctx.client("bedrock")
    policy_arn = bedrock.create_automated_reasoning_policy(
        name=ctx.unique_name("sim2real-arp-recancel-"),
        tags=[{"key": "sim2real", "value": CHECK}],
    )["policyArn"]
    ctx.on_cleanup(lambda arn=policy_arn: _remove_policy(bedrock, arn))

    build_id = bedrock.start_automated_reasoning_policy_build_workflow(
        policyArn=policy_arn,
        buildWorkflowType="INGEST_CONTENT",
        sourceContent={
            "workflowContent": {
                "documents": [
                    {
                        "document": _RULES_TEXT.encode("utf-8"),
                        "documentContentType": "txt",
                        "documentName": "lending-rules.txt",
                    }
                ]
            }
        },
    )["buildWorkflowId"]
    ctx.on_cleanup(lambda bid=build_id: _end_build(bedrock, policy_arn, bid))

    bedrock.cancel_automated_reasoning_policy_build_workflow(
        policyArn=policy_arn, buildWorkflowId=build_id
    )
    first = _status_until_ended(bedrock, policy_arn, build_id, _budget_s(ctx, 600.0))

    again = bedrock.cancel_automated_reasoning_policy_build_workflow(
        policyArn=policy_arn, buildWorkflowId=build_id
    )
    status = again["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 202, f"a repeated cancel answered HTTP {status!r}, expected 202"

    after = bedrock.get_automated_reasoning_policy_build_workflow(
        policyArn=policy_arn, buildWorkflowId=build_id
    )
    assert after["status"] == first["status"], (
        f"the repeated cancel moved the build workflow from {first['status']!r} to "
        f"{after['status']!r}"
    )
    assert after["updatedAt"] == first["updatedAt"], (
        f"the repeated cancel moved updatedAt from {first['updatedAt']!r} to {after['updatedAt']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
