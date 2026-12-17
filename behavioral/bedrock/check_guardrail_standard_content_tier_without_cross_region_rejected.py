"""guardrail-standard-content-tier-without-cross-region-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "guardrail-standard-content-tier-without-cross-region-rejected"
GROUP = "validation"
SERVICES = ["bedrock"]


def _refused(fn) -> tuple[str, str]:
    """The (code, message) pair ``fn`` is refused with; an accepted call is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call was accepted: {out!r}")


def _guardrail(bedrock, name: str, tier: str) -> dict:
    return bedrock.create_guardrail(
        name=name,
        description="content filters on a single tier",
        blockedInputMessaging="This prompt is not allowed.",
        blockedOutputsMessaging="This answer is not allowed.",
        contentPolicyConfig={
            "filtersConfig": [
                {"type": "HATE", "inputStrength": "MEDIUM", "outputStrength": "MEDIUM"}
            ],
            "tierConfig": {"tierName": tier},
        },
        tags=[{"key": "sim2real", "value": CHECK}],
    )


def _listed(bedrock) -> set[str]:
    paginator = bedrock.get_paginator("list_guardrails")
    return {item["name"] for page in paginator.paginate() for item in page["guardrails"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The STANDARD content-filter tier requires cross-Region inference: without a crossRegionConfig
    CreateGuardrail is refused and nothing is created, while the CLASSIC tier is accepted as is.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_GuardrailContentFiltersTierConfig.html
    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-cross-region.html
    """
    bedrock = ctx.client("bedrock")
    classic = ctx.unique_name("sim2real-gr-classic-")
    standard = ctx.unique_name("sim2real-gr-standard-")

    ok = _guardrail(bedrock, classic, "CLASSIC")
    gid = ok["guardrailId"]

    def _delete() -> None:
        try:
            bedrock.delete_guardrail(guardrailIdentifier=gid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_delete)
    detail = bedrock.get_guardrail(guardrailIdentifier=gid)
    assert detail["contentPolicy"]["tier"]["tierName"] == "CLASSIC", (
        f"the control guardrail reads back tier {detail['contentPolicy']['tier']!r}"
    )
    assert "crossRegionDetails" not in detail, (
        f"a guardrail made without crossRegionConfig reports {detail.get('crossRegionDetails')!r}"
    )

    got = _refused(lambda: _guardrail(bedrock, standard, "STANDARD"))
    want = (
        "ValidationException",
        "Can't configure guardrail policy tier. Enable cross-Region inference for your guardrail"
        " to use Standard tier. For more information, see the Amazon Bedrock documentation.",
    )
    assert got == want, f"STANDARD without crossRegionConfig gave {got!r}, expected {want!r}"

    names = _listed(bedrock)
    assert standard not in names, f"the refused STANDARD request created guardrail {standard!r}"
    assert classic in names, f"the CLASSIC control {classic!r} is absent from ListGuardrails"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
