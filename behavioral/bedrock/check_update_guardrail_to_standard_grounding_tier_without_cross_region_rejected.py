"""update-guardrail-to-standard-grounding-tier-without-cross-region-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-guardrail-to-standard-grounding-tier-without-cross-region-rejected"
GROUP = "validation"
SERVICES = ["bedrock"]

# The guardrail profile each documented source Region uses for cross-Region inference, as the
# "Supported Regions for cross-Region guardrail inference" page lists them; the STANDARD tier is
# offered only in these Regions, so the check is meaningful only where a profile is listed.
_PROFILE_BY_SOURCE_REGION = {
    **dict.fromkeys(("us-east-1", "us-east-2", "us-west-1", "us-west-2"), "us.guardrail.v1:0"),
    **dict.fromkeys(("us-gov-east-1", "us-gov-west-1"), "us-gov.guardrail.v1:0"),
    **dict.fromkeys(
        ("eu-central-1", "eu-west-1", "eu-west-3", "eu-north-1", "eu-south-1", "eu-south-2",
         "il-central-1"),
        "eu.guardrail.v1:0",
    ),
    "eu-west-2": "uk.guardrail.v1:0",
    "ca-central-1": "ca.guardrail.v1:0",
    **dict.fromkeys(
        ("ap-south-1", "ap-northeast-1", "ap-northeast-2", "ap-southeast-1", "ap-southeast-2",
         "ap-southeast-3", "ap-southeast-4", "ap-southeast-5", "ap-southeast-7", "ap-east-2",
         "me-central-1"),
        "apac.guardrail.v1:0",
    ),
}

_BLOCKED_IN = "This prompt cannot be processed."
_BLOCKED_OUT = "This answer was withheld."


def _refused(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success raises naming its result."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was expected to be refused but succeeded: {answer!r}")


def _grounding(tier):
    return {
        "filtersConfig": [{"type": "GROUNDING", "threshold": 0.7}],
        "tierConfig": {"tierName": tier},
    }


def _state(ctx, bc, gid, cap_s=120.0):
    """(grounding tier, profile id or None, grounding threshold) of the DRAFT once it is READY."""
    left = ctx.time_left()
    limit = cap_s if left is None else max(1.0, min(cap_s, left - 10.0))
    deadline = time.monotonic() + limit
    while True:
        got = bc.get_guardrail(guardrailIdentifier=gid)
        if got["status"] == "READY":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the guardrail draft was still {got['status']!r} after {limit:.0f}s")
        time.sleep(2.0)
    policy = got["contextualGroundingPolicy"]
    profile = got.get("crossRegionDetails", {}).get("guardrailProfileId")
    return policy["tier"]["tierName"], profile, policy["filters"][0]["threshold"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateGuardrail moving contextual grounding to the STANDARD tier without a guardrail profile
    is refused and leaves the CLASSIC draft as it was; the same update with a profile applies.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-cross-region.html
    """
    bc = ctx.client("bedrock")
    profile = _PROFILE_BY_SOURCE_REGION[ctx.region]

    name = ctx.unique_name("sim2real-grupd-")
    gid = bc.create_guardrail(
        name=name,
        contextualGroundingPolicyConfig=_grounding("CLASSIC"),
        blockedInputMessaging=_BLOCKED_IN,
        blockedOutputsMessaging=_BLOCKED_OUT,
        tags=[{"key": "sim2real", "value": CHECK}],
    )["guardrailId"]
    assert re.fullmatch(r"[a-z0-9]{1,64}", gid), f"the guardrail id has an unexpected shape ({len(gid)} chars)"

    def _delete() -> None:
        try:
            bc.delete_guardrail(guardrailIdentifier=gid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_delete)
    before = _state(ctx, bc, gid)
    assert before == ("CLASSIC", None, 0.7), f"the new guardrail reads back as {before!r}"

    def _update(tier, threshold, **extra):
        cfg = _grounding(tier)
        cfg["filtersConfig"][0]["threshold"] = threshold
        return bc.update_guardrail(
            guardrailIdentifier=gid, name=name,
            contextualGroundingPolicyConfig=cfg,
            blockedInputMessaging=_BLOCKED_IN, blockedOutputsMessaging=_BLOCKED_OUT,
            **extra,
        )

    got = _refused(lambda: _update("STANDARD", 0.8))
    assert got == (
        "ValidationException",
        "Can't configure guardrail policy tier. Enable cross-Region inference for your guardrail "
        "to use Standard tier. For more information, see the Amazon Bedrock documentation.",
    ), f"moving to the STANDARD tier with no profile was refused as {got!r}"
    unchanged = _state(ctx, bc, gid)
    assert unchanged == before, f"the refused update still changed the draft to {unchanged!r}"

    _update("STANDARD", 0.8, crossRegionConfig={"guardrailProfileIdentifier": profile})
    after = _state(ctx, bc, gid)
    assert after == ("STANDARD", profile, 0.8), (
        f"the update naming profile {profile!r} left the draft as {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
