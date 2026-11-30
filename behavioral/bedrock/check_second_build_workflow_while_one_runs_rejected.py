"""second-build-workflow-while-one-runs-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "second-build-workflow-while-one-runs-rejected"
GROUP = "state-machine"
SERVICES = ["bedrock"]

_RULES_TEXT = (
    b"A gym member may book at most three classes per week. A booking cancelled less "
    b"than two hours before the class counts as attended. Members on a student plan "
    b"may not book classes before eight in the morning."
)
_DONE = ("COMPLETED", "FAILED", "CANCELLED")


def _code_and_message(call) -> tuple[str, str]:
    """The refusal ``call`` raises as (code, message); an accepted call is a failure."""
    try:
        accepted = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, the call was accepted: {accepted!r}")


def _start_build(bedrock, policy_arn: str, doc_name: str) -> str:
    started = bedrock.start_automated_reasoning_policy_build_workflow(
        policyArn=policy_arn,
        buildWorkflowType="INGEST_CONTENT",
        sourceContent={
            "workflowContent": {
                "documents": [
                    {
                        "document": _RULES_TEXT,
                        "documentContentType": "txt",
                        "documentName": doc_name,
                    }
                ]
            }
        },
    )
    return started["buildWorkflowId"]


def _summaries(bedrock, policy_arn: str) -> dict[str, str]:
    """buildWorkflowId -> status for every build workflow of the policy, all pages."""
    found: dict[str, str] = {}
    token = None
    while True:
        kwargs = {"policyArn": policy_arn}
        if token:
            kwargs["nextToken"] = token
        page = bedrock.list_automated_reasoning_policy_build_workflows(**kwargs)
        for row in page["automatedReasoningPolicyBuildWorkflowSummaries"]:
            found[row["buildWorkflowId"]] = row["status"]
        token = page.get("nextToken")
        if not token:
            return found


def _ids_converge(bedrock, policy_arn: str, want: set[str], budget_s: float = 60.0) -> set[str]:
    """Workflow ids of the policy, read until they equal ``want`` or the budget runs out."""
    end = time.monotonic() + budget_s
    while True:
        ids = set(_summaries(bedrock, policy_arn))
        if ids == want or time.monotonic() > end:
            return ids
        time.sleep(2)


def _await_done(bedrock, policy_arn: str, workflow_id: str, budget_s: float = 600.0) -> str:
    end = time.monotonic() + budget_s
    status = None
    while time.monotonic() < end:
        status = bedrock.get_automated_reasoning_policy_build_workflow(
            policyArn=policy_arn, buildWorkflowId=workflow_id
        )["status"]
        if status in _DONE:
            return status
        time.sleep(2)
    raise AssertionError(f"workflow did not finish within {budget_s:.0f}s; last status {status!r}")


def _stop_build(bedrock, policy_arn: str, workflow_id: str) -> None:
    """Cancel the workflow and wait until it has finished, so the policy is idle when deleted."""
    try:
        bedrock.cancel_automated_reasoning_policy_build_workflow(
            policyArn=policy_arn, buildWorkflowId=workflow_id
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _await_done(bedrock, policy_arn, workflow_id)


def _remove_policy(bedrock, policy_arn: str) -> None:
    try:
        bedrock.delete_automated_reasoning_policy(policyArn=policy_arn, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """While one build workflow of a policy is in progress, starting another is refused with
    ResourceInUseException and adds none; once the first is cancelled, the same start succeeds.
    """
    bedrock = ctx.client("bedrock")
    policy_arn = bedrock.create_automated_reasoning_policy(
        name=ctx.unique_name("sim2real-arp-busy-"),
        tags=[{"key": "sim2real", "value": CHECK}],
    )["policyArn"]
    ctx.on_cleanup(lambda arn=policy_arn: _remove_policy(bedrock, arn))

    running_id = _start_build(bedrock, policy_arn, "gym-rules.txt")
    ctx.on_cleanup(lambda wid=running_id: _stop_build(bedrock, policy_arn, wid))

    code, message = _code_and_message(
        lambda: _start_build(bedrock, policy_arn, "gym-rules-again.txt")
    )
    assert code == "ResourceInUseException", (
        f"a second start during a running build gave {code!r}, expected ResourceInUseException"
    )
    # Only the wording and the policy's own resource part are graded; the account and Region the
    # ARN carries between them are not.
    want_tail = f":{policy_arn.split(':', 5)[-1]}"
    assert message.startswith("Existing build workflow in progress for policy arn: arn:") and (
        message.endswith(want_tail)
    ), f"the refusal message does not name the busy policy as expected: {message!r}"

    ids = _ids_converge(bedrock, policy_arn, {running_id})
    assert ids == {running_id}, (
        f"the refused start left {len(ids)} workflow(s) on the policy; expected only the running one"
    )

    bedrock.cancel_automated_reasoning_policy_build_workflow(
        policyArn=policy_arn, buildWorkflowId=running_id
    )
    final = _await_done(bedrock, policy_arn, running_id)
    assert final == "CANCELLED", f"the cancelled workflow finished as {final!r}, expected CANCELLED"

    next_id = _start_build(bedrock, policy_arn, "gym-rules-again.txt")
    ctx.on_cleanup(lambda wid=next_id: _stop_build(bedrock, policy_arn, wid))
    ids = _ids_converge(bedrock, policy_arn, {running_id, next_id})
    assert ids == {running_id, next_id}, (
        f"after the accepted start the policy lists {len(ids)} workflow(s), expected 2"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
