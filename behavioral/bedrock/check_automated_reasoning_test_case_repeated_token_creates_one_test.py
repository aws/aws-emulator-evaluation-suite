"""automated-reasoning-test-case-repeated-token-creates-one-test."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automated-reasoning-test-case-repeated-token-creates-one-test"
GROUP = "idempotency"
SERVICES = ["bedrock"]

_DEFINITION = {
    "version": "1.0",
    "types": [],
    "rules": [],
    "variables": [
        {"name": "orderShipped", "type": "BOOL", "description": "Whether the order left the warehouse."}
    ],
}
_GUARD = "The order shipped on Monday."
_QUERY = "Has the order shipped?"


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


def _test_ids(br, policy_arn: str) -> list:
    """Every test case id the policy lists, in list order, following nextToken."""
    ids: list = []
    kwargs = {"policyArn": policy_arn, "maxResults": 50}
    while True:
        page = br.list_automated_reasoning_policy_test_cases(**kwargs)
        ids.extend(t["testCaseId"] for t in page["testCases"])
        token = page.get("nextToken")
        if not token:
            return ids
        kwargs["nextToken"] = token


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateAutomatedReasoningPolicyTestCase sent twice with one client token answers the same
    test id and stores one test; the same body under a fresh token stores a second test.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_CreateAutomatedReasoningPolicyTestCase.html
    """
    br = ctx.client("bedrock")
    name = ctx.unique_name("sim2real-artc-tok-")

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

    body = {
        "policyArn": policy_arn,
        "guardContent": _GUARD,
        "queryContent": _QUERY,
        "expectedAggregatedFindingsResult": "SATISFIABLE",
        "confidenceThreshold": 0.5,
    }
    token = f"tc-{uuid.uuid4().hex}"
    first = br.create_automated_reasoning_policy_test_case(clientRequestToken=token, **body)
    first_id = first["testCaseId"]
    assert re.fullmatch(r"[0-9A-Z]{12}", first_id), (
        f"the test case id is not 12 uppercase alphanumerics: {len(first_id)} chars"
    )
    assert first["policyArn"] == policy_arn, "the test case answer names another policy"

    again = br.create_automated_reasoning_policy_test_case(clientRequestToken=token, **body)
    assert again["testCaseId"] == first_id, (
        f"a repeated token answered a different test id ({len(again['testCaseId'])} chars) "
        "instead of the first call's"
    )

    ids = _test_ids(br, policy_arn)
    assert ids == [first_id], f"after two calls with one token the policy lists {len(ids)} tests, expected 1"

    stored = br.get_automated_reasoning_policy_test_case(policyArn=policy_arn, testCaseId=first_id)["testCase"]
    got = (stored["guardContent"], stored.get("queryContent"), stored["expectedAggregatedFindingsResult"])
    assert got == (_GUARD, _QUERY, "SATISFIABLE"), f"the stored test reads {got!r}"

    other = br.create_automated_reasoning_policy_test_case(clientRequestToken=f"tc-{uuid.uuid4().hex}", **body)
    other_id = other["testCaseId"]
    assert re.fullmatch(r"[0-9A-Z]{12}", other_id), (
        f"the second test case id is not 12 uppercase alphanumerics: {len(other_id)} chars"
    )
    assert other_id != first_id, "a fresh token with the same body answered the first test's id"

    ids = _test_ids(br, policy_arn)
    assert sorted(ids) == sorted([first_id, other_id]), (
        f"after a fresh token the policy lists {len(ids)} tests, expected the 2 created"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
