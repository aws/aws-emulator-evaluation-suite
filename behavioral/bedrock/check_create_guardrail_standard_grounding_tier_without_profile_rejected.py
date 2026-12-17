"""create-guardrail-standard-grounding-tier-without-profile-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-guardrail-standard-grounding-tier-without-profile-rejected"
GROUP = "validation"
SERVICES = ["bedrock"]

# Geography prefix of the system-defined guardrail profile for a source Region.
_GEOGRAPHY = {"us": "us", "eu": "eu", "ap": "apac", "ca": "ca"}


def _guardrail_profile(region: str) -> str:
    geo = _GEOGRAPHY.get(region.split("-")[0])
    if geo is None:
        raise AssertionError(f"no guardrail profile geography is known for Region {region!r}")
    return f"{geo}.guardrail.v1:0"


def _remove(bedrock, guardrail_id: str) -> None:
    """DeleteGuardrail, then read until the guardrail is not found."""
    try:
        bedrock.delete_guardrail(guardrailIdentifier=guardrail_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for _ in range(30):
        try:
            bedrock.get_guardrail(guardrailIdentifier=guardrail_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2.0)
    raise AssertionError("guardrail still found after DeleteGuardrail")


def _listed(bedrock, name: str) -> bool:
    for page in bedrock.get_paginator("list_guardrails").paginate():
        if any(g["name"] == name for g in page["guardrails"]):
            return True
    return False


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateGuardrail refuses the STANDARD contextual grounding tier without a guardrail profile
    and creates nothing; the same request with the Region's profile creates the guardrail.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_GuardrailContextualGroundingTierConfig.html
    """
    bedrock = ctx.client("bedrock")
    name = ctx.unique_name("sim2real-grnoprof-")
    request = {
        "name": name,
        "contextualGroundingPolicyConfig": {
            "filtersConfig": [{"type": "RELEVANCE", "threshold": 0.5}],
            "tierConfig": {"tierName": "STANDARD"},
        },
        "blockedInputMessaging": "Prompt refused.",
        "blockedOutputsMessaging": "Response refused.",
        "tags": [{"key": "sim2real", "value": CHECK}],
    }

    try:
        unexpected = bedrock.create_guardrail(**request)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        ctx.on_cleanup(lambda gid=unexpected["guardrailId"]: _remove(bedrock, gid))
        raise AssertionError(f"STANDARD tier with no profile created {unexpected['guardrailId']!r}")
    expected = (
        "ValidationException",
        "Can't configure guardrail policy tier. Enable cross-Region inference for your guardrail "
        "to use Standard tier. For more information, see the Amazon Bedrock documentation.",
    )
    assert got == expected, (
        f"STANDARD grounding tier without a guardrail profile gave {got!r}"
    )
    assert not _listed(bedrock, name), f"refused guardrail {name!r} appears in ListGuardrails"

    profile = _guardrail_profile(ctx.region)
    made = bedrock.create_guardrail(
        crossRegionConfig={"guardrailProfileIdentifier": profile}, **request
    )
    ctx.on_cleanup(lambda gid=made["guardrailId"]: _remove(bedrock, gid))
    read = bedrock.get_guardrail(guardrailIdentifier=made["guardrailId"])
    tier = read["contextualGroundingPolicy"]["tier"]["tierName"]
    assert (read["name"], tier) == (name, "STANDARD"), (
        f"guardrail with a profile reads back name {read['name']!r} and tier {tier!r}"
    )
    assert read["crossRegionDetails"]["guardrailProfileId"] == profile, (
        f"guardrail profile reads back as {read['crossRegionDetails']!r}, expected {profile!r}"
    )
    # The same listing that showed no refused guardrail shows the created one under this name.
    for _ in range(10):
        if _listed(bedrock, name):
            break
        time.sleep(2.0)
    else:
        raise AssertionError(f"created guardrail {name!r} never appears in ListGuardrails")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
