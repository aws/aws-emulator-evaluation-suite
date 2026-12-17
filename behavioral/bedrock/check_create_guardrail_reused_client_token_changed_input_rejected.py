"""create-guardrail-reused-client-token-changed-input-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-guardrail-reused-client-token-changed-input-rejected"
GROUP = "idempotency"
SERVICES = ["bedrock"]


def _delete_guardrail(bedrock, guardrail_id: str) -> None:
    try:
        bedrock.delete_guardrail(guardrailIdentifier=guardrail_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted where a refusal was expected: {out!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateGuardrail refuses a used client token sent with changed input, the guardrail keeps
    its messaging, and the token with its original input still returns that guardrail.
    """
    bedrock = ctx.client("bedrock")
    token = ctx.unique_name("sim2real-token-")
    body = {
        "name": ctx.unique_name("sim2real-gtoken-"),
        "wordPolicyConfig": {"wordsConfig": [{"text": "pineapple"}]},
        "blockedInputMessaging": "That request is blocked.",
        "blockedOutputsMessaging": "That answer is blocked.",
        "tags": [{"key": "sim2real", "value": CHECK}],
    }
    gid = bedrock.create_guardrail(clientRequestToken=token, **body)["guardrailId"]
    ctx.on_cleanup(lambda g=gid: _delete_guardrail(bedrock, g))

    changed = dict(body, blockedInputMessaging="That prompt is blocked.")
    got = _refusal(lambda: bedrock.create_guardrail(clientRequestToken=token, **changed))
    expected = (
        "ConflictException",
        "Your request contains different parameters from a previous request with the same client "
        "token. Retry the request with a different client token or with the same request "
        "parameters as the request that originally sent this client token.",
    )
    assert got == expected, f"reused token with changed input: expected {expected!r}, got {got!r}"

    kept = bedrock.get_guardrail(guardrailIdentifier=gid)
    assert kept["blockedInputMessaging"] == "That request is blocked.", (
        f"the refused request left blockedInputMessaging {kept['blockedInputMessaging']!r}"
    )

    replay = bedrock.create_guardrail(clientRequestToken=token, **body)
    if replay["guardrailId"] != gid:
        ctx.on_cleanup(lambda g=replay["guardrailId"]: _delete_guardrail(bedrock, g))
    assert (replay["guardrailId"], replay["version"]) == (gid, "DRAFT"), (
        f"the token with its original input answered version {replay['version']!r} of "
        f"{'the same' if replay['guardrailId'] == gid else 'another'} guardrail"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
