"""guardrail-standard-topic-tier-without-cross-region-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "guardrail-standard-topic-tier-without-cross-region-rejected"
GROUP = "validation"
SERVICES = ["bedrock"]

_TOPIC = {
    "name": "Gardening",
    "definition": "Advice about growing plants, soil, pruning or watering a garden.",
    "type": "DENY",
}


def _expect_refusal(call) -> tuple[str, str]:
    """Run ``call`` and hand back its error code and message; raise if AWS accepted it."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call should have been refused, AWS answered {answer!r}")


def _make(bedrock, name: str, tier: str) -> dict:
    return bedrock.create_guardrail(
        name=name,
        blockedInputMessaging="Topic not permitted in prompts.",
        blockedOutputsMessaging="Topic not permitted in answers.",
        topicPolicyConfig={"topicsConfig": [_TOPIC], "tierConfig": {"tierName": tier}},
        tags=[{"key": "sim2real", "value": CHECK}],
    )


def _all_names(bedrock) -> set[str]:
    seen: set[str] = set()
    for page in bedrock.get_paginator("list_guardrails").paginate():
        seen.update(g["name"] for g in page["guardrails"])
    return seen


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A denied-topic policy on the STANDARD tier with no crossRegionConfig is refused and creates
    nothing; the same denied topic on the CLASSIC tier is accepted and reads back its tier and topic.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_GuardrailTopicsTierConfig.html
    """
    bedrock = ctx.client("bedrock")
    control = ctx.unique_name("sim2real-gr-topic-classic-")
    broken = ctx.unique_name("sim2real-gr-topic-standard-")

    created = _make(bedrock, control, "CLASSIC")
    control_id = created["guardrailId"]

    def _remove() -> None:
        try:
            bedrock.delete_guardrail(guardrailIdentifier=control_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_remove)
    policy = bedrock.get_guardrail(guardrailIdentifier=control_id)["topicPolicy"]
    assert policy["tier"]["tierName"] == "CLASSIC", f"the control reads back tier {policy['tier']!r}"
    topics = [t["name"] for t in policy["topics"]]
    assert topics == [_TOPIC["name"]], f"the control reads back topics {topics!r}"

    got = _expect_refusal(lambda: _make(bedrock, broken, "STANDARD"))
    want = (
        "ValidationException",
        "Can't configure guardrail policy tier. Enable cross-Region inference for your guardrail"
        " to use Standard tier. For more information, see the Amazon Bedrock documentation.",
    )
    assert got == want, f"a STANDARD topic tier without crossRegionConfig gave {got!r}, expected {want!r}"

    names = _all_names(bedrock)
    assert broken not in names, f"the refused request left a guardrail named {broken!r}"
    assert control in names, f"the CLASSIC control {control!r} does not list"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
