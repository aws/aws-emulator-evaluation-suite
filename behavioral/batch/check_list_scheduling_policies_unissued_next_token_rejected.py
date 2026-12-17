"""list-scheduling-policies-unissued-next-token-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-scheduling-policies-unissued-next-token-rejected"
GROUP = "scheduling-policy"
SERVICES = ["batch"]

_FORGED = "c2ltMnJlYWwtbmV2ZXItaXNzdWVk"


def _drop_policy(batch, arn):
    batch.delete_scheduling_policy(arn=arn)
    left = batch.describe_scheduling_policies(arns=[arn])["schedulingPolicies"]
    assert left == [], f"scheduling policy still described after delete: {left!r}"


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListSchedulingPolicies continues from a nextToken it issued, and refuses a nextToken it never
    issued with ClientException rather than returning a page."""
    batch = ctx.client("batch")
    for _ in range(2):
        name = ctx.unique_name("sim2real-sptoken-")
        arn = batch.create_scheduling_policy(
            name=name,
            fairsharePolicy={"shareDecaySeconds": 0, "computeReservation": 0},
            tags={"sim2real": "scheduling-policy-token"},
        )["arn"]
        ctx.on_cleanup(lambda a=arn: _drop_policy(batch, a))
        shape = rf"arn:aws[a-z-]*:batch:{re.escape(ctx.region)}:{ctx.account}:scheduling-policy/{re.escape(name)}"
        assert re.fullmatch(shape, arn), "created ARN is not a scheduling-policy ARN for the new name"

    first = batch.list_scheduling_policies(maxResults=1)
    assert len(first["schedulingPolicies"]) == 1, f"maxResults=1 page held {first['schedulingPolicies']!r}"
    issued = first.get("nextToken")
    assert isinstance(issued, str) and issued, (
        f"two or more policies exist, yet the first one-item page carried nextToken {issued!r}"
    )
    assert issued != _FORGED, "the issued nextToken equals the never-issued token the refusal uses"
    second = batch.list_scheduling_policies(maxResults=1, nextToken=issued)
    assert len(second["schedulingPolicies"]) == 1, f"the issued token's page held {second['schedulingPolicies']!r}"
    assert second["schedulingPolicies"][0]["arn"] != first["schedulingPolicies"][0]["arn"], (
        "the issued token returned the first page's policy again"
    )

    refused = _refusal(lambda: batch.list_scheduling_policies(maxResults=1, nextToken=_FORGED))
    assert refused == ("ClientException", "Error processing next token"), f"refusal was {refused!r}"

    again = batch.list_scheduling_policies(maxResults=1, nextToken=issued)
    assert again["schedulingPolicies"] == second["schedulingPolicies"], (
        f"the issued token stopped resolving after the refusal: {again['schedulingPolicies']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
