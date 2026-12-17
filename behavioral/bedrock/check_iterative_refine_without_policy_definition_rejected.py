"""iterative-refine-without-policy-definition-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "iterative-refine-without-policy-definition-rejected"
GROUP = "validation"
SERVICES = ["bedrock"]

_DEFINITION = {
    "version": "1.0",
    "types": [],
    "variables": [
        {
            "name": "booksOnLoan",
            "type": "INT",
            "description": "How many library books the member currently has on loan.",
        },
        {
            "name": "mayBorrow",
            "type": "BOOL",
            "description": "Whether the member may borrow another book today.",
        },
    ],
    "rules": [
        {
            "id": "L00000000001",
            "expression": "(=> (>= booksOnLoan 6) (not mayBorrow))",
            "alternateExpression": "A member holding six or more books may not borrow another.",
        },
    ],
}

_SOURCE = (
    b"Library members may hold up to six books at once. A member who already holds six "
    b"books cannot borrow another until one is returned. Reference books never leave the "
    b"reading room."
)
_FEEDBACK = "Add a rule stating that reference books cannot be borrowed."
_FINISHED = frozenset({"COMPLETED", "FAILED", "CANCELLED"})


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; raises if the call is accepted."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the start was accepted where a refusal was expected: {answer!r}")


def _workflow_ids(bedrock, policy_arn: str) -> set[str]:
    found: set[str] = set()
    kwargs = {"policyArn": policy_arn}
    while True:
        page = bedrock.list_automated_reasoning_policy_build_workflows(**kwargs)
        found.update(
            w["buildWorkflowId"] for w in page["automatedReasoningPolicyBuildWorkflowSummaries"]
        )
        token = page.get("nextToken")
        if not token:
            return found
        kwargs["nextToken"] = token


def _until_listed(bedrock, policy_arn: str, want: set[str], budget_s: float = 60.0) -> set[str]:
    """The policy's workflow ids, read until they equal ``want`` or the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = _workflow_ids(bedrock, policy_arn)
        if seen == want or time.monotonic() > deadline:
            return seen
        time.sleep(2)


def _stop_workflow(bedrock, policy_arn: str, workflow_id: str, budget_s: float = 600.0) -> None:
    """Cancel the workflow unless it already finished, then wait for a finished status."""
    status = bedrock.get_automated_reasoning_policy_build_workflow(
        policyArn=policy_arn, buildWorkflowId=workflow_id
    )["status"]
    if status not in _FINISHED:
        try:
            bedrock.cancel_automated_reasoning_policy_build_workflow(
                policyArn=policy_arn, buildWorkflowId=workflow_id
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    deadline = time.monotonic() + budget_s
    while True:
        status = bedrock.get_automated_reasoning_policy_build_workflow(
            policyArn=policy_arn, buildWorkflowId=workflow_id
        )["status"]
        if status in _FINISHED:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"build workflow still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _remove_policy(bedrock, policy_arn: str) -> None:
    try:
        bedrock.delete_automated_reasoning_policy(policyArn=policy_arn, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _remove_test_case(bedrock, policy_arn: str, test_id: str) -> None:
    try:
        stamp = bedrock.get_automated_reasoning_policy_test_case(
            policyArn=policy_arn, testCaseId=test_id
        )["testCase"]["updatedAt"]
        bedrock.delete_automated_reasoning_policy_test_case(
            policyArn=policy_arn, testCaseId=test_id, lastUpdatedAt=stamp
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _refine_source(definition=None) -> dict:
    source = {
        "workflowContent": {
            "iterativeRefinementContent": {
                "documents": [
                    {
                        "document": _SOURCE,
                        "documentContentType": "txt",
                        "documentName": "lending-rules.txt",
                    }
                ],
                "feedback": _FEEDBACK,
            }
        }
    }
    if definition is not None:
        source["policyDefinition"] = definition
    return source


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An ITERATIVELY_REFINE_POLICY build that omits policyDefinition is refused and starts no
    workflow, while the same request carrying the policy's current definition starts one.
    """
    bedrock = ctx.client("bedrock")
    policy_arn = bedrock.create_automated_reasoning_policy(
        name=ctx.unique_name("sim2real-arp-refine-"),
        policyDefinition=_DEFINITION,
        tags=[{"key": "sim2real", "value": CHECK}],
    )["policyArn"]
    ctx.on_cleanup(lambda arn=policy_arn: _remove_policy(bedrock, arn))

    # Refinement works from the policy's tests, so both starts below see one attached.
    test_id = bedrock.create_automated_reasoning_policy_test_case(
        policyArn=policy_arn,
        guardContent="A member holding six books may borrow a seventh today.",
        queryContent="Can I borrow another book if I already have six?",
        expectedAggregatedFindingsResult="INVALID",
    )["testCaseId"]
    ctx.on_cleanup(lambda tid=test_id: _remove_test_case(bedrock, policy_arn, tid))

    got = _refusal(
        lambda: bedrock.start_automated_reasoning_policy_build_workflow(
            policyArn=policy_arn,
            buildWorkflowType="ITERATIVELY_REFINE_POLICY",
            sourceContent=_refine_source(),
        )
    )
    expected = ("ValidationException", "Invalid content for workflow type.")
    assert got == expected, f"refining without a policy definition gave {got!r}, expected {expected!r}"

    current = bedrock.export_automated_reasoning_policy_version(policyArn=policy_arn)[
        "policyDefinition"
    ]
    started = bedrock.start_automated_reasoning_policy_build_workflow(
        policyArn=policy_arn,
        buildWorkflowType="ITERATIVELY_REFINE_POLICY",
        sourceContent=_refine_source(current),
    )["buildWorkflowId"]
    ctx.on_cleanup(lambda wid=started: _stop_workflow(bedrock, policy_arn, wid))

    listed = _until_listed(bedrock, policy_arn, {started})
    assert listed == {started}, (
        f"the policy lists {len(listed)} build workflow(s) after one refused and one accepted "
        f"start; expected exactly the accepted one"
    )
    described = bedrock.get_automated_reasoning_policy_build_workflow(
        policyArn=policy_arn, buildWorkflowId=started
    )
    assert described["buildWorkflowType"] == "ITERATIVELY_REFINE_POLICY", (
        f"the started workflow reads back as type {described['buildWorkflowType']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
