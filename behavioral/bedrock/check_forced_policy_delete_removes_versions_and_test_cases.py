"""forced-policy-delete-removes-versions-and-test-cases."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "forced-policy-delete-removes-versions-and-test-cases"
GROUP = "state-machine"
SERVICES = ["bedrock"]

_DEFINITION = {
    "version": "1",
    "types": [],
    "variables": [
        {
            "name": "isRaining",
            "type": "BOOL",
            "description": "True when rain is falling at the trailhead.",
        },
        {
            "name": "trailOpen",
            "type": "BOOL",
            "description": "True when the hiking trail is open to walkers.",
        },
    ],
    "rules": [{"id": "TRAILRULE001", "expression": "(=> isRaining (not trailOpen))"}],
}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteAutomatedReasoningPolicy with force=true removes the draft, its numbered version and
    its test case together; each then reads as not found.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_DeleteAutomatedReasoningPolicy.html
    """
    bedrock = ctx.client("bedrock")
    created = bedrock.create_automated_reasoning_policy(
        name=ctx.unique_name("sim2real-arp-cascade-"),
        policyDefinition=_DEFINITION,
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    draft_arn = created["policyArn"]
    ctx.on_cleanup(
        _teardown(
            lambda: bedrock.delete_automated_reasoning_policy(policyArn=draft_arn, force=True),
            "ResourceNotFoundException",
        )
    )

    version_arn = bedrock.create_automated_reasoning_policy_version(
        policyArn=draft_arn, lastUpdatedDefinitionHash=created["definitionHash"]
    )["policyArn"]
    case_id = bedrock.create_automated_reasoning_policy_test_case(
        policyArn=draft_arn,
        guardContent="It is raining at the trailhead, so the trail is closed to walkers.",
        expectedAggregatedFindingsResult="VALID",
    )["testCaseId"]

    listed = bedrock.list_automated_reasoning_policy_test_cases(policyArn=draft_arn)["testCases"]
    assert [c["testCaseId"] for c in listed] == [case_id], (
        f"expected the draft to list exactly its one test case before the delete, got {listed!r}"
    )
    held = bedrock.get_automated_reasoning_policy(policyArn=version_arn)["policyArn"]
    assert held == version_arn, f"expected the new version to read back, got {held!r}"

    bedrock.delete_automated_reasoning_policy(policyArn=draft_arn, force=True)

    draft_gone = _until_refused(
        lambda: bedrock.get_automated_reasoning_policy(policyArn=draft_arn),
        "the force-deleted draft to stop reading back",
    )
    want_draft = ("ResourceNotFoundException", "Policy does not exist")
    assert draft_gone == want_draft, f"expected the draft to answer {want_draft!r}, got {draft_gone!r}"

    version_gone = _until_refused(
        lambda: bedrock.get_automated_reasoning_policy(policyArn=version_arn),
        "the version of the force-deleted draft to stop reading back",
    )
    # With the draft gone, a versioned ARN answers as a missing policy, not a missing version.
    want_version = ("ResourceNotFoundException", "Policy does not exist")
    assert version_gone == want_version, (
        f"expected the version to go with the draft and answer {want_version!r}, got {version_gone!r}"
    )

    case_gone = _until_refused(
        lambda: bedrock.get_automated_reasoning_policy_test_case(
            policyArn=draft_arn, testCaseId=case_id
        ),
        "the test case of the force-deleted draft to stop reading back",
    )
    # A test case read under a deleted policy is refused for the policy, not the test case.
    want_case = ("ResourceNotFoundException", "Policy was not found")
    assert case_gone == want_case, (
        f"expected the test case to go with the draft and answer {want_case!r}, got {case_gone!r}"
    )

    # A repeat forced delete of the dead draft is refused rather than answered as a success.
    again = _refusal(
        lambda: bedrock.delete_automated_reasoning_policy(policyArn=draft_arn, force=True)
    )
    want_again = ("ResourceNotFoundException", "Policy was not found")
    assert again == want_again, (
        f"expected a repeat forced delete to answer {want_again!r}, got {again!r}"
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
