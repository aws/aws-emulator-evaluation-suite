"""apply-guardrail-version-length-and-leading-zero-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "apply-guardrail-version-length-and-leading-zero-rejected"
GROUP = "guardrail-version-grammar"
SERVICES = ["bedrock-runtime"]

_MISSING = "The guardrail identifier or version provided in the request does not exist."
_LEADING_ZERO = (
    "1 validation error detected: Value '0' at 'guardrailVersion' failed to satisfy constraint: "
    "Member must satisfy regular expression pattern: (([1-9][0-9]{0,7})|(DRAFT)|(ENFORCED))"
)


def _drop_guardrail(bedrock, guardrail_id: str):
    """Delete the guardrail; only its own not-found code counts as already gone."""

    def undo() -> None:
        try:
            bedrock.delete_guardrail(guardrailIdentifier=guardrail_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _await_ready(bedrock, guardrail_id: str, budget_s: float = 120.0) -> None:
    """Poll the DRAFT until it reports READY; raise on FAILED or when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        status = bedrock.get_guardrail(guardrailIdentifier=guardrail_id, guardrailVersion="DRAFT")["status"]
        if status == "READY":
            return
        if status == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"guardrail never became READY; last status {status!r}")
        time.sleep(2)


def _refusal(fn):
    """(code, message) of the refusal; a call that is accepted raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted: action={answer.get('action')!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Versions 99999999 and 100000000 both pass the version pattern and are reported missing,
    version 0 fails the pattern with its constraint message, and DRAFT on the same guardrail applies.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_ApplyGuardrail.html
    """
    bedrock = ctx.client("bedrock")
    runtime = ctx.client("bedrock-runtime")

    created = bedrock.create_guardrail(
        name=ctx.unique_name("sim2real-gr-ver-"),
        description="sim2real guardrail for version grammar",
        wordPolicyConfig={"wordsConfig": [{"text": "plorvexin"}]},
        blockedInputMessaging="Prompt refused.",
        blockedOutputsMessaging="Reply refused.",
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    guardrail_id = created["guardrailId"]
    ctx.on_cleanup(_drop_guardrail(bedrock, guardrail_id))
    _await_ready(bedrock, guardrail_id)

    def apply(version: str):
        return runtime.apply_guardrail(
            guardrailIdentifier=guardrail_id,
            guardrailVersion=version,
            source="INPUT",
            content=[{"text": {"text": "Say plorvexin twice."}}],
        )

    control = apply("DRAFT")
    assert control["action"] == "GUARDRAIL_INTERVENED", (
        f"DRAFT did not apply the word filter: action={control['action']!r}"
    )

    eight = _refusal(lambda: apply("99999999"))
    assert eight == ("ValidationException", _MISSING), (
        f"an eight-digit version that was never published answered {eight!r}"
    )

    nine = _refusal(lambda: apply("100000000"))
    assert nine == ("ValidationException", _MISSING), f"a nine-digit version answered {nine!r}"

    zero = _refusal(lambda: apply("0"))
    assert zero == ("ValidationException", _LEADING_ZERO), f"version 0 answered {zero!r}"

    again = apply("DRAFT")
    assert again["action"] == "GUARDRAIL_INTERVENED", (
        f"DRAFT stopped applying after the refusals: action={again['action']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
