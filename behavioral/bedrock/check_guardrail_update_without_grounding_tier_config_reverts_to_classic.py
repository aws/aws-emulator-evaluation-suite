"""guardrail-update-without-grounding-tier-config-reverts-to-classic."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "guardrail-update-without-grounding-tier-config-reverts-to-classic"
GROUP = "state-machine"
SERVICES = ["bedrock"]

# Geography prefix of the system-defined guardrail profile for a source Region.
_PROFILE_PREFIX = {"us": "us", "eu": "eu", "ap": "apac", "ca": "ca"}
_GROUNDING_FILTERS = [{"type": "GROUNDING", "threshold": 0.6}]
_MESSAGES = {
    "blockedInputMessaging": "This prompt is not allowed.",
    "blockedOutputsMessaging": "This answer is not allowed.",
}


def _profile_id(region: str) -> str:
    prefix = _PROFILE_PREFIX.get(region.split("-")[0])
    if prefix is None:
        raise AssertionError(f"no guardrail profile geography is known for Region {region!r}")
    return f"{prefix}.guardrail.v1:0"


def _wait_ready(bedrock, guardrail_id: str) -> dict:
    """GetGuardrail of the draft once its status leaves CREATING/UPDATING."""
    deadline = time.monotonic() + 120.0
    while True:
        got = bedrock.get_guardrail(guardrailIdentifier=guardrail_id, guardrailVersion="DRAFT")
        if got["status"] not in ("CREATING", "UPDATING"):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"guardrail still {got['status']!r} after 120 s")
        time.sleep(2.0)


def _delete_guardrail(bedrock, guardrail_id: str) -> None:
    """Delete the guardrail and wait until GetGuardrail no longer finds it."""
    try:
        bedrock.delete_guardrail(guardrailIdentifier=guardrail_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + 60.0
    while time.monotonic() < deadline:
        try:
            bedrock.get_guardrail(guardrailIdentifier=guardrail_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2.0)
    raise AssertionError("guardrail still readable 60 s after DeleteGuardrail")


def _tier(got: dict) -> str:
    policy = got.get("contextualGroundingPolicy")
    assert policy is not None, f"GetGuardrail carries no contextualGroundingPolicy: {sorted(got)!r}"
    return policy["tier"]["tierName"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An UpdateGuardrail whose contextual grounding policy omits tierConfig sets the draft's
    grounding tier back to CLASSIC; naming STANDARD again in a later update restores it.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_GuardrailContextualGroundingPolicyConfig.html
    """
    bedrock = ctx.client("bedrock")
    name = ctx.unique_name("sim2real-grtier-")
    cross_region = {"guardrailProfileIdentifier": _profile_id(ctx.region)}

    created = bedrock.create_guardrail(
        name=name,
        contextualGroundingPolicyConfig={
            "filtersConfig": _GROUNDING_FILTERS,
            "tierConfig": {"tierName": "STANDARD"},
        },
        crossRegionConfig=cross_region,
        tags=[{"key": "sim2real", "value": CHECK}],
        **_MESSAGES,
    )
    guardrail_id = created["guardrailId"]
    ctx.on_cleanup(lambda gid=guardrail_id: _delete_guardrail(bedrock, gid))

    first = _wait_ready(bedrock, guardrail_id)
    assert first["status"] == "READY", f"new guardrail reached {first['status']!r}, not READY"
    assert _tier(first) == "STANDARD", (
        f"guardrail created with grounding tier STANDARD reads back {_tier(first)!r}"
    )

    bedrock.update_guardrail(
        guardrailIdentifier=guardrail_id,
        name=name,
        contextualGroundingPolicyConfig={"filtersConfig": _GROUNDING_FILTERS},
        crossRegionConfig=cross_region,
        **_MESSAGES,
    )
    after_omit = _wait_ready(bedrock, guardrail_id)
    assert after_omit["status"] == "READY", (
        f"guardrail reached {after_omit['status']!r} after the update, not READY"
    )
    assert _tier(after_omit) == "CLASSIC", (
        f"an update with no tierConfig left the grounding tier at {_tier(after_omit)!r}, "
        f"expected CLASSIC"
    )
    filters = after_omit["contextualGroundingPolicy"]["filters"]
    assert [(f["type"], f["threshold"]) for f in filters] == [("GROUNDING", 0.6)], (
        f"grounding filters after the update were {filters!r}"
    )
    assert after_omit["crossRegionDetails"]["guardrailProfileId"] == cross_region[
        "guardrailProfileIdentifier"
    ], f"guardrail profile changed by the update: {after_omit.get('crossRegionDetails')!r}"

    bedrock.update_guardrail(
        guardrailIdentifier=guardrail_id,
        name=name,
        contextualGroundingPolicyConfig={
            "filtersConfig": _GROUNDING_FILTERS,
            "tierConfig": {"tierName": "STANDARD"},
        },
        crossRegionConfig=cross_region,
        **_MESSAGES,
    )
    restored = _wait_ready(bedrock, guardrail_id)
    assert _tier(restored) == "STANDARD", (
        f"an update naming tier STANDARD left the grounding tier at {_tier(restored)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
