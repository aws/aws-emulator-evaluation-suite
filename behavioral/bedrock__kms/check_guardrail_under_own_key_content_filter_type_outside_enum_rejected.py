"""guardrail-under-own-key-content-filter-type-outside-enum-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "guardrail-under-own-key-content-filter-type-outside-enum-rejected"
GROUP = "validation"
SERVICES = ["bedrock", "kms"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_guardrail(bedrock, gid: str) -> None:
    """Delete the guardrail and read until it is gone, so the key it uses outlives it."""
    bedrock.delete_guardrail(guardrailIdentifier=gid)
    deadline = time.monotonic() + 120
    while True:
        try:
            bedrock.get_guardrail(guardrailIdentifier=gid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("guardrail still reads back 120 s after its delete")
        time.sleep(2)


def _request(name: str, key_arn: str, category: str) -> dict:
    return {
        "name": name,
        "blockedInputMessaging": "Input withheld by a content filter.",
        "blockedOutputsMessaging": "Output withheld by a content filter.",
        "contentPolicyConfig": {
            "filtersConfig": [
                {"type": "HATE", "inputStrength": "MEDIUM", "outputStrength": "MEDIUM"},
                {"type": category, "inputStrength": "HIGH", "outputStrength": "HIGH"},
            ]
        },
        "kmsKeyId": key_arn,
        "tags": [{"key": "sim2real", "value": CHECK}],
    }


def _refusal(ctx, bedrock, request: dict) -> tuple[str, str]:
    """CreateGuardrail's (code, message); an unexpected success is torn down and raises."""
    try:
        made = bedrock.create_guardrail(**request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    gid = made["guardrailId"]
    ctx.on_cleanup(_teardown(lambda g=gid: _drop_guardrail(bedrock, g), "ResourceNotFoundException"))
    raise AssertionError("CreateGuardrail accepted a content filter type outside the enum")


def _names_listed(bedrock) -> set[str]:
    names = set()
    for page in bedrock.get_paginator("list_guardrails").paginate():
        names.update(g["name"] for g in page["guardrails"])
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateGuardrail under a customer key refuses a content filter whose type is outside SEXUAL,
    VIOLENCE, HATE, INSULTS, MISCONDUCT and PROMPT_ATTACK with ValidationException and creates
    nothing; the same request naming INSULTS creates a guardrail under that key.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_GuardrailContentFilterConfig.html
    """
    kms = ctx.client("kms")
    bedrock = ctx.client("bedrock")

    key = kms.create_key(
        Description="sim2real guardrail filter type key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(
        lambda k=key["KeyId"]: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7)
    )

    refused_name = ctx.unique_name("sim2real-xsvc-gbad-")
    code, message = _refusal(ctx, bedrock, _request(refused_name, key["Arn"], "PROFANITY"))
    # The member index in the message is 1-based: the off-enum filter is the second entry.
    prefix = (
        "1 validation error detected: Value at 'contentPolicyConfig.filtersConfig.2.member.type' "
        "failed to satisfy constraint: Member must satisfy enum value set: ["
    )
    # The enum set renders in no documented order: its members are graded as a set, and the exact
    # message is rebuilt in the order this refusal lists them.
    order = [v.strip() for v in message[len(prefix) :].rstrip("]").split(",")]
    allowed = ["HATE", "INSULTS", "MISCONDUCT", "PROMPT_ATTACK", "SEXUAL", "VIOLENCE"]
    assert sorted(order) == allowed, f"the refusal answered {(code, message)!r}"
    expected = prefix + ", ".join(order) + "]"
    assert (code, message) == ("ValidationException", expected), (
        f"an off-enum content filter type answered {(code, message)!r}"
    )

    control_name = ctx.unique_name("sim2real-xsvc-gok-")
    made = bedrock.create_guardrail(**_request(control_name, key["Arn"], "INSULTS"))
    gid = made["guardrailId"]
    ctx.on_cleanup(_teardown(lambda g=gid: _drop_guardrail(bedrock, g), "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{1,64}", gid), f"guardrailId {gid!r} is not a guardrail id"

    got = bedrock.get_guardrail(guardrailIdentifier=gid)
    assert got.get("kmsKeyArn") == key["Arn"], "the control guardrail does not report its customer key"
    types = sorted(f["type"] for f in got.get("contentPolicy", {}).get("filters", []))
    assert types == ["HATE", "INSULTS"], f"the control guardrail reads filter types {types!r}"

    # A new guardrail is listed once the list catches up with the create, bounded.
    deadline = time.monotonic() + 60
    names = _names_listed(bedrock)
    while control_name not in names and time.monotonic() < deadline:
        time.sleep(2)
        names = _names_listed(bedrock)
    assert control_name in names, "ListGuardrails does not show the control guardrail"
    assert refused_name not in names, "ListGuardrails shows a guardrail under the refused name"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
