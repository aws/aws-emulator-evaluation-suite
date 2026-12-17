"""iterative-refinement-six-documents-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "iterative-refinement-six-documents-rejected"
GROUP = "validation"
SERVICES = ["bedrock"]

_ENDED = ("COMPLETED", "FAILED", "CANCELLED")
_LIMIT = 5


def _definition() -> dict:
    return {
        "version": "1",
        "types": [],
        "variables": [
            {
                "name": "parcelWeightKg",
                "type": "INT",
                "description": "Weight of the parcel in kilograms.",
            },
            {
                "name": "shipsByFreight",
                "type": "BOOL",
                "description": "Whether the parcel is shipped by freight rather than by courier.",
            },
        ],
        "rules": [{"id": "SHIP00000001", "expression": "(=> (> parcelWeightKg 10) shipsByFreight)"}],
    }


def _documents(count: int) -> list:
    return [
        {
            "document": f"Shipping rule {n}. A parcel over 10 kg ships by freight.".encode(),
            "documentContentType": "txt",
            "documentName": f"shipping-rule-{n}",
        }
        for n in range(1, count + 1)
    ]


def _content(count: int) -> dict:
    return {
        "policyDefinition": _definition(),
        "workflowContent": {"iterativeRefinementContent": {"documents": _documents(count)}},
    }


def _error_of(fn) -> tuple:
    """(code, message) ``fn`` was refused with; raises AssertionError when it was accepted."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted but should have been refused: {out!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_case(bedrock, policy_arn: str, case_id: str) -> None:
    current = bedrock.get_automated_reasoning_policy_test_case(
        policyArn=policy_arn, testCaseId=case_id
    )["testCase"]
    bedrock.delete_automated_reasoning_policy_test_case(
        policyArn=policy_arn, testCaseId=case_id, lastUpdatedAt=current["updatedAt"]
    )


def _all_workflows(bedrock, policy_arn: str) -> list:
    rows, token = [], None
    while True:
        req = {"policyArn": policy_arn}
        if token:
            req["nextToken"] = token
        page = bedrock.list_automated_reasoning_policy_build_workflows(**req)
        rows.extend(page["automatedReasoningPolicyBuildWorkflowSummaries"])
        token = page.get("nextToken")
        if not token:
            return rows


def _wait_listed(bedrock, policy_arn: str, budget_s: float = 60.0) -> list:
    """Workflow ids on the policy, re-read until at least one appears or the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        ids = [w["buildWorkflowId"] for w in _all_workflows(bedrock, policy_arn)]
        if ids:
            return ids
        if time.monotonic() > deadline:
            raise AssertionError(f"no build workflow listed on the policy within {budget_s}s")
        time.sleep(2)


def _cancel_and_wait(bedrock, policy_arn: str, workflow_id: str, budget_s: float = 600.0) -> None:
    deadline = time.monotonic() + budget_s
    status = bedrock.get_automated_reasoning_policy_build_workflow(
        policyArn=policy_arn, buildWorkflowId=workflow_id
    )["status"]
    if status not in _ENDED and status != "CANCEL_REQUESTED":
        bedrock.cancel_automated_reasoning_policy_build_workflow(
            policyArn=policy_arn, buildWorkflowId=workflow_id
        )
    while status not in _ENDED:
        if time.monotonic() > deadline:
            raise AssertionError(f"workflow still {status!r} after {budget_s}s")
        time.sleep(2)
        status = bedrock.get_automated_reasoning_policy_build_workflow(
            policyArn=policy_arn, buildWorkflowId=workflow_id
        )["status"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Iterative refinement takes at most five source documents: six are refused and start no
    workflow, while exactly five on the same policy are accepted.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_AutomatedReasoningPolicyIterativeRefinementContent.html
    """
    bedrock = ctx.client("bedrock")
    raw = ctx.client("bedrock", config=Config(parameter_validation=False))

    policy_arn = bedrock.create_automated_reasoning_policy(
        name=ctx.unique_name("sim2real-arsixdocs-"),
        policyDefinition=_definition(),
        tags=[{"key": "sim2real", "value": CHECK}],
    )["policyArn"]
    ctx.on_cleanup(
        _teardown(
            lambda: bedrock.delete_automated_reasoning_policy(policyArn=policy_arn, force=True),
            "ResourceNotFoundException",
        )
    )

    case_id = bedrock.create_automated_reasoning_policy_test_case(
        policyArn=policy_arn,
        queryContent="Does a 12 kg parcel ship by freight?",
        guardContent="Yes, a 12 kg parcel ships by freight.",
        expectedAggregatedFindingsResult="VALID",
    )["testCaseId"]
    ctx.on_cleanup(
        _teardown(lambda: _remove_case(bedrock, policy_arn, case_id), "ResourceNotFoundException")
    )

    got = _error_of(
        lambda: raw.start_automated_reasoning_policy_build_workflow(
            policyArn=policy_arn,
            buildWorkflowType="ITERATIVELY_REFINE_POLICY",
            sourceContent=_content(_LIMIT + 1),
        )
    )
    expected = (
        "ValidationException",
        "1 validation error detected: Value at "
        "'sourceContent.workflowContent.iterativeRefinementContent.documents' "
        f"failed to satisfy constraint: Member must have length less than or equal to {_LIMIT}",
    )
    assert got == expected, f"six documents: expected {expected!r}, got {got!r}"

    after_refusal = _all_workflows(bedrock, policy_arn)
    assert after_refusal == [], f"the refused start recorded workflows: {after_refusal!r}"

    workflow_id = bedrock.start_automated_reasoning_policy_build_workflow(
        policyArn=policy_arn,
        buildWorkflowType="ITERATIVELY_REFINE_POLICY",
        sourceContent=_content(_LIMIT),
    )["buildWorkflowId"]
    ctx.on_cleanup(lambda: _cancel_and_wait(bedrock, policy_arn, workflow_id))

    ids = _wait_listed(bedrock, policy_arn)
    assert ids == [workflow_id], f"after the five-document start the policy lists {ids!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
