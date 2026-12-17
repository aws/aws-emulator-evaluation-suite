"""automated-reasoning-test-case-reused-token-other-body-rejected."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automated-reasoning-test-case-reused-token-other-body-rejected"
GROUP = "idempotency"
SERVICES = ["bedrock"]

_DEFINITION = {
    "version": "1.0",
    "types": [],
    "rules": [],
    "variables": [
        {"name": "roomBooked", "type": "BOOL", "description": "Whether the meeting room is reserved."}
    ],
}


def _gone_ok(undo, *codes: str):
    """A cleanup running ``undo()`` that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    result.pop("ResponseMetadata", None)
    raise AssertionError(f"expected a refusal, but the call answered {sorted(result)!r}")


def _test_ids(br, policy_arn: str) -> list:
    """Every test case id the policy lists, following nextToken."""
    ids: list = []
    kwargs = {"policyArn": policy_arn, "maxResults": 50}
    while True:
        page = br.list_automated_reasoning_policy_test_cases(**kwargs)
        ids.extend(t["testCaseId"] for t in page["testCases"])
        token = page.get("nextToken")
        if not token:
            return ids
        kwargs["nextToken"] = token


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A client token already used for one test case is refused when sent with a different
    guard content, and the policy keeps only the first test with its original content.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_CreateAutomatedReasoningPolicyTestCase.html
    """
    br = ctx.client("bedrock")
    name = ctx.unique_name("sim2real-artc-mis-")

    created = br.create_automated_reasoning_policy(
        name=name,
        policyDefinition=_DEFINITION,
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    policy_arn = created["policyArn"]
    ctx.on_cleanup(_gone_ok(
        lambda a=policy_arn: br.delete_automated_reasoning_policy(policyArn=a, force=True),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(
        rf"arn:aws(-[^:]+)?:bedrock:{re.escape(ctx.region)}:{ctx.account}:automated-reasoning-policy/[a-z0-9]{{12}}",
        policy_arn,
    ), f"the new policy's ARN is not an unversioned automated-reasoning-policy ARN: {len(policy_arn)} chars"

    token = f"tc-{uuid.uuid4().hex}"
    first = br.create_automated_reasoning_policy_test_case(
        policyArn=policy_arn,
        clientRequestToken=token,
        guardContent="Room 4 is booked for the afternoon.",
        expectedAggregatedFindingsResult="VALID",
    )
    first_id = first["testCaseId"]
    assert re.fullmatch(r"[0-9A-Z]{12}", first_id), (
        f"the test case id is not 12 uppercase alphanumerics: {len(first_id)} chars"
    )

    got = _refusal(lambda: br.create_automated_reasoning_policy_test_case(
        policyArn=policy_arn,
        clientRequestToken=token,
        guardContent="Room 4 is free all day.",
        expectedAggregatedFindingsResult="VALID",
    ))
    assert got == (
        "ConflictException",
        "A different request was previously submitted with the same ClientRequestToken",
    ), (
        f"reusing a token with other guard content answered {got!r}"
    )

    ids = _test_ids(br, policy_arn)
    assert ids == [first_id], f"after the refused reuse the policy lists {len(ids)} tests, expected 1"
    kept = br.get_automated_reasoning_policy_test_case(policyArn=policy_arn, testCaseId=first_id)["testCase"]
    assert kept["guardContent"] == "Room 4 is booked for the afternoon.", (
        f"the first test's guard content now reads {kept['guardContent']!r}"
    )

    control = br.create_automated_reasoning_policy_test_case(
        policyArn=policy_arn,
        clientRequestToken=f"tc-{uuid.uuid4().hex}",
        guardContent="Room 4 is free all day.",
        expectedAggregatedFindingsResult="VALID",
    )
    control_id = control["testCaseId"]
    assert re.fullmatch(r"[0-9A-Z]{12}", control_id), (
        f"the control test case id is not 12 uppercase alphanumerics: {len(control_id)} chars"
    )
    ids = _test_ids(br, policy_arn)
    assert sorted(ids) == sorted([first_id, control_id]), (
        f"the same body under a fresh token left {len(ids)} tests listed, expected 2"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
