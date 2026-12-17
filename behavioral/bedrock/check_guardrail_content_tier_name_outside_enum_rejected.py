"""guardrail-content-tier-name-outside-enum-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "guardrail-content-tier-name-outside-enum-rejected"
GROUP = "validation"
SERVICES = ["bedrock"]

_FILTERS = [{"type": "VIOLENCE", "inputStrength": "HIGH", "outputStrength": "HIGH"}]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the request was expected to be refused but succeeded: {result!r}")


def _create(bedrock, name: str, tier: str) -> dict:
    return bedrock.create_guardrail(
        name=name,
        blockedInputMessaging="Input refused by policy.",
        blockedOutputsMessaging="Output refused by policy.",
        contentPolicyConfig={"filtersConfig": _FILTERS, "tierConfig": {"tierName": tier}},
        tags=[{"key": "sim2real", "value": CHECK}],
    )


def _drop(bedrock, guardrail_id: str):
    def undo() -> None:
        try:
            bedrock.delete_guardrail(guardrailIdentifier=guardrail_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _names(bedrock) -> set[str]:
    pages = bedrock.get_paginator("list_guardrails").paginate()
    return {g["name"] for page in pages for g in page["guardrails"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A content-filter tierName other than CLASSIC or STANDARD is refused with a ValidationException
    and creates no guardrail, while the same request naming CLASSIC creates one that reads it back.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_GuardrailContentFiltersTierConfig.html
    """
    bedrock = ctx.client("bedrock")
    good_name = ctx.unique_name("sim2real-gr-tier-ok-")
    bad_name = ctx.unique_name("sim2real-gr-tier-bad-")

    made = _create(bedrock, good_name, "CLASSIC")
    ctx.on_cleanup(_drop(bedrock, made["guardrailId"]))
    read = bedrock.get_guardrail(guardrailIdentifier=made["guardrailId"])
    tier = read["contentPolicy"]["tier"]["tierName"]
    assert tier == "CLASSIC", f"the CLASSIC guardrail reads back content tier {tier!r}"

    got = _refusal(lambda: _create(bedrock, bad_name, "PREMIUM"))
    expected = (
        "ValidationException",
        "1 validation error detected: Value at 'contentPolicyConfig.tierConfig.tierName' failed to"
        " satisfy constraint: Member must satisfy enum value set: [CLASSIC, STANDARD]",
    )
    assert got == expected, f"an out-of-enum content tier gave {got!r}, expected {expected!r}"

    names = _names(bedrock)
    assert bad_name not in names, f"the refused request still created guardrail {bad_name!r}"
    assert good_name in names, f"the accepted guardrail {good_name!r} is missing from ListGuardrails"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
