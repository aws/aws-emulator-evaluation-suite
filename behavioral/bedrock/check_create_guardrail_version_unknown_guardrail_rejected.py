"""create-guardrail-version-unknown-guardrail-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-guardrail-version-unknown-guardrail-rejected"
GROUP = "validation"
SERVICES = ["bedrock"]

# Well-formed against the identifier pattern, and never minted for a guardrail of this check.
_ABSENT_ID = "zz00zz00zz00"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; raises if the call is accepted."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the version was created where a refusal was expected: {answer!r}")


def _draft_ready(bedrock, guardrail_id: str, budget_s: float = 180.0) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        status = bedrock.get_guardrail(guardrailIdentifier=guardrail_id)["status"]
        if status in ("READY", "FAILED") or time.monotonic() > deadline:
            return status
        time.sleep(2)


def _drop_guardrail(bedrock, guardrail_arn: str, budget_s: float = 180.0) -> None:
    """Delete the guardrail once none of its versions is still settling, which DeleteGuardrail refuses."""
    deadline = time.monotonic() + budget_s
    try:
        while time.monotonic() < deadline:
            listed = bedrock.list_guardrails(guardrailIdentifier=guardrail_arn)["guardrails"]
            if all(g["status"] in ("READY", "FAILED") for g in listed):
                break
            time.sleep(2)
        bedrock.delete_guardrail(guardrailIdentifier=guardrail_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateGuardrailVersion naming a guardrail that does not exist, by id or by ARN, is refused
    with ResourceNotFoundException, and the caller's own guardrail still versions as "1".
    """
    bedrock = ctx.client("bedrock")
    created = bedrock.create_guardrail(
        name=ctx.unique_name("sim2real-gr-absent-"),
        blockedInputMessaging="Blocked on the way in.",
        blockedOutputsMessaging="Blocked on the way out.",
        wordPolicyConfig={"wordsConfig": [{"text": "lorem ipsum"}]},
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    own_id, own_arn = created["guardrailId"], created["guardrailArn"]
    ctx.on_cleanup(lambda arn=own_arn: _drop_guardrail(bedrock, arn))
    draft = _draft_ready(bedrock, own_id)
    assert draft == "READY", f"the guardrail's draft settled as {draft!r}, expected 'READY'"

    absent_arn = own_arn[: own_arn.rindex("/") + 1] + _ABSENT_ID
    for label, ident in (("id", _ABSENT_ID), ("ARN", absent_arn)):
        got = _refusal(lambda i=ident: bedrock.create_guardrail_version(guardrailIdentifier=i))
        expected = ("ResourceNotFoundException", "This guardrail does not exist.")
        assert got == expected, (
            f"versioning an absent guardrail by its {label} gave {got!r}, expected {expected!r}"
        )

    # The refused calls versioned nothing: the caller's own guardrail still lists only its draft.
    listed = bedrock.list_guardrails(guardrailIdentifier=own_arn)["guardrails"]
    versions = sorted(g["version"] for g in listed)
    assert versions == ["DRAFT"], (
        f"the caller's guardrail listed versions {versions!r} before any version call, expected ['DRAFT']"
    )

    made = bedrock.create_guardrail_version(guardrailIdentifier=own_id)
    assert made["version"] == "1", (
        f"the caller's own guardrail numbered its first version {made['version']!r}, expected '1'"
    )
    read = bedrock.get_guardrail(guardrailIdentifier=own_id, guardrailVersion="1")
    assert read["guardrailId"] == own_id, "GetGuardrail of version 1 answered another guardrail"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
