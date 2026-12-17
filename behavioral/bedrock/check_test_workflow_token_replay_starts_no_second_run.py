"""test-workflow-token-replay-starts-no-second-run."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-workflow-token-replay-starts-no-second-run"
GROUP = "idempotency"
SERVICES = ["bedrock"]

_RULES = (
    b"Library lending rules. A member may borrow at most five books at a time. A loan lasts "
    b"twenty-one days. A member with an overdue book may not borrow another book until the "
    b"overdue book is returned."
)
_BUILD_DONE = ("COMPLETED", "FAILED", "CANCELLED")
_RUN_DONE = ("COMPLETED", "FAILED")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _build_status(bedrock, policy_arn: str, build_id: str, budget_s: float = 1200.0) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        status = bedrock.get_automated_reasoning_policy_build_workflow(
            policyArn=policy_arn, buildWorkflowId=build_id
        )["status"]
        if status in _BUILD_DONE:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"build workflow still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _result(bedrock, policy_arn: str, build_id: str, case_id: str):
    """The test result, or None while the service has not recorded one yet."""
    try:
        return bedrock.get_automated_reasoning_policy_test_result(
            policyArn=policy_arn, buildWorkflowId=build_id, testCaseId=case_id
        )["testResult"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _finished_run(bedrock, policy_arn, build_id, case_id, newer_than=None, budget_s=900.0):
    """Poll until a terminal run is recorded, one updated after ``newer_than`` when given."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _result(bedrock, policy_arn, build_id, case_id)
        if (
            got is not None
            and got["testRunStatus"] in _RUN_DONE
            and (newer_than is None or got["updatedAt"] > newer_than)
        ):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"no finished test run within {budget_s:.0f}s; last read {got!r}")
        time.sleep(2)


def _delete_policy(bedrock, policy_arn: str, build: dict) -> None:
    """Let a started build and any test run settle, then delete the policy with its artifacts."""
    if build.get("id"):
        _build_status(bedrock, policy_arn, build["id"], budget_s=300.0)
        if build.get("case"):
            deadline = time.monotonic() + 300.0
            while time.monotonic() < deadline:
                got = _result(bedrock, policy_arn, build["id"], build["case"])
                if got is None or got["testRunStatus"] in _RUN_DONE + ("NOT_STARTED",):
                    break
                time.sleep(2)
    bedrock.delete_automated_reasoning_policy(policyArn=policy_arn, force=True)


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """StartAutomatedReasoningPolicyTestWorkflow repeated with the same clientRequestToken succeeds,
    is not refused as a concurrent run, and starts no second run, so a new token's start after it is
    accepted; that new run then makes a third token's start refused as in progress.
    """
    bedrock = ctx.client("bedrock")
    policy_arn = bedrock.create_automated_reasoning_policy(
        name=ctx.unique_name("sim2real-arp-tok-"),
        tags=[{"key": "sim2real", "value": CHECK}],
    )["policyArn"]
    build: dict = {}
    ctx.on_cleanup(
        _teardown(lambda: _delete_policy(bedrock, policy_arn, build), "ResourceNotFoundException")
    )

    build["id"] = bedrock.start_automated_reasoning_policy_build_workflow(
        policyArn=policy_arn,
        buildWorkflowType="INGEST_CONTENT",
        sourceContent={
            "workflowContent": {
                "documents": [
                    {"document": _RULES, "documentContentType": "txt", "documentName": "lending"}
                ]
            }
        },
    )["buildWorkflowId"]
    status = _build_status(bedrock, policy_arn, build["id"])
    assert status == "COMPLETED", f"the policy build ended {status!r}"

    build["case"] = bedrock.create_automated_reasoning_policy_test_case(
        policyArn=policy_arn,
        guardContent="A member with an overdue book borrowed a new book the next day.",
        expectedAggregatedFindingsResult="INVALID",
    )["testCaseId"]

    token = ctx.unique_name("sim2real-tw-")
    start = dict(
        policyArn=policy_arn,
        buildWorkflowId=build["id"],
        testCaseIds=[build["case"]],
        clientRequestToken=token,
    )
    first = bedrock.start_automated_reasoning_policy_test_workflow(**start)
    assert first["policyArn"] == policy_arn, f"the start answered for {first['policyArn']!r}"

    # Without a token this second start would be refused while the first run is active.
    replay = bedrock.start_automated_reasoning_policy_test_workflow(**start)
    assert replay["policyArn"] == first["policyArn"], f"the replay answered {replay!r}"

    done = _finished_run(bedrock, policy_arn, build["id"], build["case"])
    stamp = done["updatedAt"]

    late = bedrock.start_automated_reasoning_policy_test_workflow(**start)
    assert late["policyArn"] == policy_arn, f"the replay after the run answered {late!r}"
    # Had the replay started a run, that run would hold the workflow and this start with a new
    # token would be refused as in progress; it is accepted, so the replay started nothing.
    fresh = dict(start, clientRequestToken=ctx.unique_name("sim2real-tw-"))
    bedrock.start_automated_reasoning_policy_test_workflow(**fresh)

    # Control: the run the new token started does make another new token's start refused.
    other = dict(start, clientRequestToken=ctx.unique_name("sim2real-tw-"))
    try:
        bedrock.start_automated_reasoning_policy_test_workflow(**other)
    except ClientError as exc:
        err = exc.response["Error"]
        code, message = err["Code"], err.get("Message", "")
    else:
        raise AssertionError("a start during an active run with a new token was accepted")
    assert code == "ResourceInUseException", f"the start during an active run raised {code!r}"
    assert message == "Testing workflow is currently in progress", (
        f"the in-progress refusal said {message!r}"
    )

    rerun = _finished_run(bedrock, policy_arn, build["id"], build["case"], newer_than=stamp)
    assert rerun["testCase"]["testCaseId"] == build["case"], f"the new run tested {rerun['testCase']!r}"
    assert rerun["policyArn"] == policy_arn, f"the new run belongs to {rerun['policyArn']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
