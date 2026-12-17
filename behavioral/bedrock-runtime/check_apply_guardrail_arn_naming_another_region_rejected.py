"""apply-guardrail-arn-naming-another-region-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "apply-guardrail-arn-naming-another-region-rejected"
GROUP = "guardrail-identifier"
SERVICES = ["bedrock-runtime"]

_MISMATCH = "Guardrail was enabled but input is in incorrect format."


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
    """A guardrail ARN is honoured only in its own Region: the ARN CreateGuardrail returned applies,
    while the same ARN with another Region's code is refused, and the returned ARN still applies.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_ApplyGuardrail.html
    """
    bedrock = ctx.client("bedrock")
    runtime = ctx.client("bedrock-runtime")

    created = bedrock.create_guardrail(
        name=ctx.unique_name("sim2real-gr-arn-"),
        description="sim2real guardrail addressed by ARN",
        wordPolicyConfig={"wordsConfig": [{"text": "vandrelix"}]},
        blockedInputMessaging="Prompt refused.",
        blockedOutputsMessaging="Reply refused.",
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    guardrail_id = created["guardrailId"]
    ctx.on_cleanup(_drop_guardrail(bedrock, guardrail_id))
    _await_ready(bedrock, guardrail_id)

    arn = created["guardrailArn"]
    home = f":bedrock:{ctx.region}:"
    assert home in arn and arn.endswith(f":guardrail/{guardrail_id}"), (
        f"CreateGuardrail returned an ARN not of the guardrail's Region and id (shape {arn.count(':')} colons)"
    )
    # Any Region other than the guardrail's own; the claim is only that it differs.
    elsewhere = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    foreign_arn = arn.replace(home, f":bedrock:{elsewhere}:")

    def apply(identifier: str):
        return runtime.apply_guardrail(
            guardrailIdentifier=identifier,
            guardrailVersion="DRAFT",
            source="INPUT",
            content=[{"text": {"text": "Please spell vandrelix."}}],
        )

    control = apply(arn)
    assert control["action"] == "GUARDRAIL_INTERVENED", (
        f"the guardrail's own ARN did not apply its word filter: action={control['action']!r}"
    )

    refused = _refusal(lambda: apply(foreign_arn))
    assert refused == ("ValidationException", _MISMATCH), (
        f"the ARN naming Region {elsewhere} answered {refused!r}"
    )

    again = apply(arn)
    assert again["action"] == "GUARDRAIL_INTERVENED", (
        f"the guardrail's own ARN stopped applying after the refusal: action={again['action']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
