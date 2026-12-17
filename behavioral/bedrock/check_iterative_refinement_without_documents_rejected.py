"""iterative-refinement-without-documents-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "iterative-refinement-without-documents-rejected"
GROUP = "validation"
SERVICES = ["bedrock"]

_TERMINAL = ("COMPLETED", "FAILED", "CANCELLED")
_SOURCE_TEXT = (
    b"Store return policy. A purchase may be returned within 30 days of delivery. "
    b"A returned purchase that is unopened earns a full refund."
)


def _definition() -> dict:
    return {
        "version": "1",
        "types": [],
        "variables": [
            {
                "name": "daysSinceDelivery",
                "type": "INT",
                "description": "Number of days between delivery of the purchase and the return.",
            },
            {
                "name": "returnAccepted",
                "type": "BOOL",
                "description": "Whether the store accepts the return of the purchase.",
            },
        ],
        "rules": [
            {"id": "RT0000000001", "expression": "(=> (> daysSinceDelivery 30) (not returnAccepted))"}
        ],
    }


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; an accepted call raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the request to be refused, but it was accepted: {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_test_case(bedrock, policy_arn: str, test_case_id: str) -> None:
    case = bedrock.get_automated_reasoning_policy_test_case(
        policyArn=policy_arn, testCaseId=test_case_id
    )["testCase"]
    bedrock.delete_automated_reasoning_policy_test_case(
        policyArn=policy_arn, testCaseId=test_case_id, lastUpdatedAt=case["updatedAt"]
    )


def _workflows(bedrock, policy_arn: str) -> list:
    found, token = [], None
    while True:
        kwargs = {"policyArn": policy_arn}
        if token:
            kwargs["nextToken"] = token
        page = bedrock.list_automated_reasoning_policy_build_workflows(**kwargs)
        found.extend(page["automatedReasoningPolicyBuildWorkflowSummaries"])
        token = page.get("nextToken")
        if not token:
            return found


def _listed_once(bedrock, policy_arn: str, budget_s: float = 60.0) -> list:
    """(id, type) of the policy's workflows, polled until at least one is listed."""
    deadline = time.monotonic() + budget_s
    while True:
        listed = [(w["buildWorkflowId"], w["buildWorkflowType"]) for w in _workflows(bedrock, policy_arn)]
        if listed:
            return listed
        if time.monotonic() > deadline:
            raise AssertionError(f"no build workflow listed on the policy within {budget_s}s")
        time.sleep(2)


def _settle(bedrock, policy_arn: str, workflow_id: str, budget_s: float = 600.0) -> None:
    """Cancel a workflow that is still running and wait until it reaches a terminal status."""
    deadline = time.monotonic() + budget_s
    status = bedrock.get_automated_reasoning_policy_build_workflow(
        policyArn=policy_arn, buildWorkflowId=workflow_id
    )["status"]
    if status not in _TERMINAL and status != "CANCEL_REQUESTED":
        bedrock.cancel_automated_reasoning_policy_build_workflow(
            policyArn=policy_arn, buildWorkflowId=workflow_id
        )
    while status not in _TERMINAL:
        if time.monotonic() > deadline:
            raise AssertionError(f"build workflow still {status!r} after {budget_s}s")
        time.sleep(2)
        status = bedrock.get_automated_reasoning_policy_build_workflow(
            policyArn=policy_arn, buildWorkflowId=workflow_id
        )["status"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An ITERATIVELY_REFINE_POLICY build whose iterativeRefinementContent omits the required
    documents is refused and starts no workflow, while the same request carrying one source
    document is accepted.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_AutomatedReasoningPolicyIterativeRefinementContent.html
    """
    bedrock = ctx.client("bedrock")
    unchecked = ctx.client("bedrock", config=Config(parameter_validation=False))

    policy_arn = bedrock.create_automated_reasoning_policy(
        name=ctx.unique_name("sim2real-arrefine-"),
        policyDefinition=_definition(),
        tags=[{"key": "sim2real", "value": CHECK}],
    )["policyArn"]
    ctx.on_cleanup(
        _teardown(
            lambda: bedrock.delete_automated_reasoning_policy(policyArn=policy_arn, force=True),
            "ResourceNotFoundException",
        )
    )

    test_case_id = bedrock.create_automated_reasoning_policy_test_case(
        policyArn=policy_arn,
        queryContent="Can I return a purchase 45 days after delivery?",
        guardContent="No, a return 45 days after delivery is not accepted.",
        expectedAggregatedFindingsResult="VALID",
    )["testCaseId"]
    ctx.on_cleanup(
        _teardown(
            lambda: _delete_test_case(bedrock, policy_arn, test_case_id),
            "ResourceNotFoundException",
        )
    )

    got = _refusal(
        lambda: unchecked.start_automated_reasoning_policy_build_workflow(
            policyArn=policy_arn,
            buildWorkflowType="ITERATIVELY_REFINE_POLICY",
            sourceContent={
                "policyDefinition": _definition(),
                "workflowContent": {
                    "iterativeRefinementContent": {"feedback": "Keep the 30 day limit."}
                },
            },
        )
    )
    expected = (
        "ValidationException",
        "1 validation error detected: Value at "
        "'sourceContent.workflowContent.iterativeRefinementContent.documents' "
        "failed to satisfy constraint: Member must not be null",
    )
    assert got == expected, f"refinement without documents: expected {expected!r}, got {got!r}"

    leaked = _workflows(bedrock, policy_arn)
    assert leaked == [], f"the refused request left build workflows behind: {leaked!r}"

    started = bedrock.start_automated_reasoning_policy_build_workflow(
        policyArn=policy_arn,
        buildWorkflowType="ITERATIVELY_REFINE_POLICY",
        sourceContent={
            "policyDefinition": _definition(),
            "workflowContent": {
                "iterativeRefinementContent": {
                    "documents": [
                        {
                            "document": _SOURCE_TEXT,
                            "documentContentType": "txt",
                            "documentName": "return-policy",
                        }
                    ],
                    "feedback": "Keep the 30 day limit.",
                }
            },
        },
    )
    workflow_id = started["buildWorkflowId"]
    ctx.on_cleanup(lambda: _settle(bedrock, policy_arn, workflow_id))
    assert started["policyArn"] == policy_arn, (
        f"accepted start named policy {started['policyArn']!r}, expected the check's own policy"
    )

    listed = _listed_once(bedrock, policy_arn)
    assert listed == [(workflow_id, "ITERATIVELY_REFINE_POLICY")], (
        f"after one accepted start the policy lists {listed!r}, expected only the accepted workflow"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
