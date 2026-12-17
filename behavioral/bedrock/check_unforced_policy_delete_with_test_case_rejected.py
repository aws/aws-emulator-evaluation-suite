"""unforced-policy-delete-with-test-case-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unforced-policy-delete-with-test-case-rejected"
GROUP = "error-semantics"
SERVICES = ["bedrock"]

_DEFINITION = {
    "version": "1",
    "types": [],
    "variables": [
        {
            "name": "hasBoardingPass",
            "type": "BOOL",
            "description": "True when the traveller holds a valid boarding pass for the flight.",
        },
        {
            "name": "mayEnterGate",
            "type": "BOOL",
            "description": "True when the traveller is allowed through to the departure gate.",
        },
    ],
    "rules": [{"id": "GATERULE0001", "expression": "(=> mayEnterGate hasBoardingPass)"}],
}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An unforced DeleteAutomatedReasoningPolicy is refused while a test case exists, leaving
    policy and test case readable; once the test case is deleted the same unforced call succeeds.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_DeleteAutomatedReasoningPolicy.html
    """
    bedrock = ctx.client("bedrock")
    policy_arn = bedrock.create_automated_reasoning_policy(
        name=ctx.unique_name("sim2real-arp-tcblock-"),
        policyDefinition=_DEFINITION,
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
        guardContent="The traveller holds a boarding pass, so they may walk through to the gate.",
        expectedAggregatedFindingsResult="VALID",
    )["testCaseId"]

    refused = _refusal(lambda: bedrock.delete_automated_reasoning_policy(policyArn=policy_arn))
    want = ("ValidationException", "There are test cases that have not been deleted.")
    assert refused == want, f"unforced delete with a live test case: expected {want!r}, got {refused!r}"

    survivor = bedrock.get_automated_reasoning_policy(policyArn=policy_arn)
    assert survivor["policyArn"] == policy_arn, (
        f"expected the policy to survive the refused delete, read back {survivor['policyArn']!r}"
    )
    case = bedrock.get_automated_reasoning_policy_test_case(
        policyArn=policy_arn, testCaseId=case_id
    )["testCase"]
    assert case["testCaseId"] == case_id, (
        f"expected the test case to survive the refused delete, read back {case['testCaseId']!r}"
    )

    bedrock.delete_automated_reasoning_policy_test_case(
        policyArn=policy_arn, testCaseId=case_id, lastUpdatedAt=case["updatedAt"]
    )
    case_gone = _until_refused(
        lambda: bedrock.get_automated_reasoning_policy_test_case(
            policyArn=policy_arn, testCaseId=case_id
        ),
        "the deleted test case to stop reading back",
    )
    case_code, case_msg = case_gone
    assert case_code == "ResourceNotFoundException", (
        f"expected the deleted test case to answer ResourceNotFoundException, got {case_code!r}"
    )
    assert case_msg.startswith("The TestCase with testCaseId:") and case_msg.endswith(
        "does not exist"
    ), f"expected the not-found message to name the missing test case, got {case_msg!r}"
    assert case_id in case_msg and policy_arn in case_msg, (
        f"expected the not-found message to carry the test case id and the policy ARN, got {case_msg!r}"
    )

    bedrock.delete_automated_reasoning_policy(policyArn=policy_arn)

    gone = _refusal(lambda: bedrock.get_automated_reasoning_policy(policyArn=policy_arn))
    want_gone = ("ResourceNotFoundException", "Policy does not exist")
    assert gone == want_gone, (
        f"after the unforced delete succeeded, expected Get to answer {want_gone!r}, got {gone!r}"
    )


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success is an assertion failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded with {answer!r}")


def _until_refused(call, what, budget_s=60.0):
    """Repeat ``call`` until it raises, returning (code, message); still succeeding at the end fails."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            call()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}")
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
