"""guardrail-update-without-content-tier-config-reverts-to-classic."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "guardrail-update-without-content-tier-config-reverts-to-classic"
GROUP = "state-machine"
SERVICES = ["bedrock"]

_GEOGRAPHY = {"us": "us", "eu": "eu", "ap": "apac", "ca": "ca"}
_FILTERS = [
    {"type": "VIOLENCE", "inputStrength": "MEDIUM", "outputStrength": "HIGH"},
    {"type": "INSULTS", "inputStrength": "LOW", "outputStrength": "MEDIUM"},
]


def _guardrail_profile(region: str) -> str:
    """The system-defined guardrail profile for the Region's geography."""
    geo = _GEOGRAPHY.get(region.split("-")[0])
    if geo is None:
        raise AssertionError(f"no guardrail profile geography is known for Region {region!r}")
    return f"{geo}.guardrail.v1:0"


def _settled_draft(bedrock, guardrail_id: str) -> dict:
    """The draft once it is no longer CREATING or UPDATING."""
    deadline = time.monotonic() + 120.0
    while True:
        draft = bedrock.get_guardrail(guardrailIdentifier=guardrail_id, guardrailVersion="DRAFT")
        if draft["status"] not in ("CREATING", "UPDATING"):
            return draft
        if time.monotonic() > deadline:
            raise AssertionError(f"guardrail draft still {draft['status']!r} after 120 s")
        time.sleep(2.0)


def _remove(bedrock, guardrail_id: str) -> None:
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


def _content(draft: dict) -> tuple[str, list]:
    policy = draft["contentPolicy"]
    pairs = sorted((f["type"], f["inputStrength"], f["outputStrength"]) for f in policy["filters"])
    return policy["tier"]["tierName"], pairs


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An UpdateGuardrail whose content policy omits tierConfig moves the draft's content filter
    tier from STANDARD to CLASSIC while keeping the filters it names.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_GuardrailContentFiltersTierConfig.html
    """
    bedrock = ctx.client("bedrock")
    name = ctx.unique_name("sim2real-grctier-")
    common = {
        "name": name,
        "crossRegionConfig": {"guardrailProfileIdentifier": _guardrail_profile(ctx.region)},
        "blockedInputMessaging": "Input blocked by policy.",
        "blockedOutputsMessaging": "Output blocked by policy.",
    }
    want_filters = sorted((f["type"], f["inputStrength"], f["outputStrength"]) for f in _FILTERS)

    made = bedrock.create_guardrail(
        contentPolicyConfig={"filtersConfig": _FILTERS, "tierConfig": {"tierName": "STANDARD"}},
        tags=[{"key": "sim2real", "value": CHECK}],
        **common,
    )
    guardrail_id = made["guardrailId"]
    ctx.on_cleanup(lambda gid=guardrail_id: _remove(bedrock, gid))

    before = _settled_draft(bedrock, guardrail_id)
    assert before["status"] == "READY", f"new guardrail settled at {before['status']!r}"
    assert _content(before) == ("STANDARD", want_filters), (
        f"created guardrail reads back content tier and filters {_content(before)!r}"
    )

    bedrock.update_guardrail(
        guardrailIdentifier=guardrail_id, contentPolicyConfig={"filtersConfig": _FILTERS}, **common
    )
    after = _settled_draft(bedrock, guardrail_id)
    assert after["status"] == "READY", f"updated guardrail settled at {after['status']!r}"
    assert _content(after) == ("CLASSIC", want_filters), (
        f"after an update without tierConfig the content tier and filters are {_content(after)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
