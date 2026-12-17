"""create-guardrail-standard-grounding-tier-without-cross-region-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-guardrail-standard-grounding-tier-without-cross-region-rejected"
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


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success raises naming its result."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but succeeded: {result!r}")


def _drop_on_not_found(undo):
    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return _run


def _ids_named(bc, name):
    """Ids of every guardrail called ``name``, across all ListGuardrails pages."""
    found, token = [], None
    while True:
        page = bc.list_guardrails(**({"nextToken": token} if token else {}))
        found.extend(g["id"] for g in page["guardrails"] if g["name"] == name)
        token = page.get("nextToken")
        if not token:
            return found


def _until_ready(ctx, bc, gid, cap_s=120.0):
    """GetGuardrail of ``gid`` once its DRAFT is READY; raises with the last status on timeout."""
    left = ctx.time_left()
    limit = cap_s if left is None else max(1.0, min(cap_s, left - 10.0))
    deadline = time.monotonic() + limit
    while True:
        got = bc.get_guardrail(guardrailIdentifier=gid)
        if got["status"] == "READY":
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"the guardrail was still {got['status']!r} after {limit:.0f}s")
        time.sleep(2.0)


def _assert_identity(ctx, created):
    """The created guardrail's id and ARN have the documented shapes for this Region and account."""
    gid, garn = created["guardrailId"], created["guardrailArn"]
    assert re.fullmatch(r"[a-z0-9]{1,64}", gid), f"a guardrail id has an unexpected shape ({len(gid)} chars)"
    shape = rf"arn:aws[a-z-]*:bedrock:{re.escape(ctx.region)}:{ctx.account}:guardrail/{re.escape(gid)}"
    assert re.fullmatch(shape, garn), "a guardrail ARN does not name this Region, account and id"


def _create(bc, name, tier, cross_region=None):
    kw = {"crossRegionConfig": cross_region} if cross_region else {}
    return bc.create_guardrail(
        name=name,
        contextualGroundingPolicyConfig={
            "filtersConfig": [
                {"type": "GROUNDING", "threshold": 0.6},
                {"type": "RELEVANCE", "threshold": 0.5},
            ],
            "tierConfig": {"tierName": tier},
        },
        blockedInputMessaging="Prompt refused.",
        blockedOutputsMessaging="Answer refused as ungrounded.",
        tags=[{"key": "sim2real", "value": CHECK}],
        **kw,
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A contextual grounding policy on the STANDARD tier needs a guardrail profile: CreateGuardrail
    without crossRegionConfig is refused and creates nothing, while CLASSIC needs none.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-cross-region.html
    """
    bc = ctx.client("bedrock")
    profile = _PROFILE_BY_SOURCE_REGION[ctx.region]

    classic_name = ctx.unique_name("sim2real-grtier-classic-")
    classic = _create(bc, classic_name, "CLASSIC")
    ctx.on_cleanup(
        _drop_on_not_found(lambda g=classic["guardrailId"]: bc.delete_guardrail(guardrailIdentifier=g))
    )
    _assert_identity(ctx, classic)
    classic_got = _until_ready(ctx, bc, classic["guardrailId"])

    refused_name = ctx.unique_name("sim2real-grtier-std-")
    code, message = _refusal(lambda: _create(bc, refused_name, "STANDARD"))
    assert (code, message) == (
        "ValidationException",
        "Can't configure guardrail policy tier. Enable cross-Region inference for your guardrail "
        "to use Standard tier. For more information, see the Amazon Bedrock documentation.",
    ), f"STANDARD grounding tier with no crossRegionConfig was refused as {(code, message)!r}"
    leaked = _ids_named(bc, refused_name)
    for gid in leaked:
        ctx.on_cleanup(_drop_on_not_found(lambda g=gid: bc.delete_guardrail(guardrailIdentifier=g)))
    assert leaked == [], f"the refused CreateGuardrail still left {len(leaked)} guardrail(s) behind"

    accepted = _create(
        bc, refused_name, "STANDARD", cross_region={"guardrailProfileIdentifier": profile}
    )
    gid = accepted["guardrailId"]
    ctx.on_cleanup(_drop_on_not_found(lambda: bc.delete_guardrail(guardrailIdentifier=gid)))
    _assert_identity(ctx, accepted)

    got = _until_ready(ctx, bc, gid)
    tier = got["contextualGroundingPolicy"]["tier"]["tierName"]
    assert tier == "STANDARD", f"the accepted guardrail reports grounding tier {tier!r}"
    profile_id = got["crossRegionDetails"]["guardrailProfileId"]
    assert profile_id == profile, f"the accepted guardrail names profile {profile_id!r}, not {profile!r}"
    classic_tier = classic_got["contextualGroundingPolicy"]["tier"]["tierName"]
    assert classic_tier == "CLASSIC", f"the CLASSIC guardrail reports grounding tier {classic_tier!r}"
    assert "crossRegionDetails" not in classic_got, (
        f"a guardrail created without a profile reports one: {classic_got.get('crossRegionDetails')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
