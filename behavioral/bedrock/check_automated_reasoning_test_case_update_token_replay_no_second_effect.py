"""automated-reasoning-test-case-update-token-replay-no-second-effect."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automated-reasoning-test-case-update-token-replay-no-second-effect"
GROUP = "idempotency"
SERVICES = ["bedrock"]

_ORIGINAL = "Orders above fifty dollars ship at no charge."
_REVISED = "Orders above seventy dollars ship at no charge."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any error but the resource's not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    result.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _read(bedrock, policy_arn: str, case_id: str) -> dict:
    return bedrock.get_automated_reasoning_policy_test_case(
        policyArn=policy_arn, testCaseId=case_id
    )["testCase"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Replaying an UpdateAutomatedReasoningPolicyTestCase with its clientRequestToken succeeds even
    though its lastUpdatedAt is now stale, and changes nothing; a new token with it is a conflict.
    """
    bedrock = ctx.client("bedrock")
    policy = bedrock.create_automated_reasoning_policy(
        name=ctx.unique_name("sim2real-aridem-"),
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    policy_arn = policy["policyArn"]
    ctx.on_cleanup(
        _teardown(
            lambda: bedrock.delete_automated_reasoning_policy(policyArn=policy_arn),
            "ResourceNotFoundException",
        )
    )

    case_id = bedrock.create_automated_reasoning_policy_test_case(
        policyArn=policy_arn,
        guardContent=_ORIGINAL,
        expectedAggregatedFindingsResult="VALID",
    )["testCaseId"]
    ctx.on_cleanup(
        _teardown(
            lambda: bedrock.delete_automated_reasoning_policy_test_case(
                policyArn=policy_arn,
                testCaseId=case_id,
                lastUpdatedAt=_read(bedrock, policy_arn, case_id)["updatedAt"],
            ),
            "ResourceNotFoundException",
        )
    )
    original = _read(bedrock, policy_arn, case_id)

    token = f"sim2real-{uuid.uuid4()}"
    request = {
        "policyArn": policy_arn,
        "testCaseId": case_id,
        "guardContent": _REVISED,
        "lastUpdatedAt": original["updatedAt"],
        "expectedAggregatedFindingsResult": "INVALID",
        "clientRequestToken": token,
    }
    first = bedrock.update_automated_reasoning_policy_test_case(**request)
    after_first = _read(bedrock, policy_arn, case_id)
    assert (after_first["guardContent"], after_first["expectedAggregatedFindingsResult"]) == (
        _REVISED, "INVALID"
    ), (
        "the first update did not apply: content revised="
        f"{after_first['guardContent'] == _REVISED}, result={after_first['expectedAggregatedFindingsResult']!r}"
    )
    assert after_first["updatedAt"] > original["updatedAt"], (
        f"updatedAt did not advance on update: {original['updatedAt']!r} -> {after_first['updatedAt']!r}"
    )

    replay = bedrock.update_automated_reasoning_policy_test_case(**request)
    assert (replay["policyArn"], replay["testCaseId"]) == (first["policyArn"], first["testCaseId"]), (
        "the replay answered for a different test case than the first call"
    )
    after_replay = _read(bedrock, policy_arn, case_id)
    changed = sorted(k for k in set(after_first) | set(after_replay) if after_first.get(k) != after_replay.get(k))
    assert after_replay == after_first, f"the replay modified the test case again: fields {changed!r} changed"

    fresh = dict(request, clientRequestToken=f"sim2real-{uuid.uuid4()}")
    got = _refusal(lambda: bedrock.update_automated_reasoning_policy_test_case(**fresh))
    assert got == (
        "ConflictException",
        f"Conflict with updating TestCase with testCaseId: {case_id} and policyArn: {policy_arn}",
    ), f"a new token with the stale lastUpdatedAt was answered with {got!r}"
    final = _read(bedrock, policy_arn, case_id)
    assert final["updatedAt"] == after_first["updatedAt"], (
        f"the refused update still moved updatedAt to {final['updatedAt']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
