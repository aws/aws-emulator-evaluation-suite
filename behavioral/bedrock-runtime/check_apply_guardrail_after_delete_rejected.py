"""apply-guardrail-after-delete-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "apply-guardrail-after-delete-rejected"
GROUP = "lifecycle"
SERVICES = ["bedrock-runtime"]

_TRIGGER = "zentrimox"
_MISSING = "The guardrail identifier or version provided in the request does not exist."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """Return (code, message) of the refusal; an accepted call raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal; the call answered {sorted(answer)!r}")


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Once DeleteGuardrail returns, ApplyGuardrail on the deleted id is refused as a missing
    guardrail, its control-plane read and update fail not-found, and its name is free for reuse.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-delete.html
    """
    bedrock = ctx.client("bedrock")
    rt = ctx.client("bedrock-runtime")
    name = ctx.unique_name("sim2real-grd-del-")
    spec = {
        "blockedInputMessaging": "Input refused.",
        "blockedOutputsMessaging": "Output refused.",
        "wordPolicyConfig": {"wordsConfig": [{"text": _TRIGGER}]},
    }

    def create() -> str:
        made = bedrock.create_guardrail(name=name, tags=[{"key": "sim2real", "value": CHECK}], **spec)
        gid = made["guardrailId"]
        ctx.on_cleanup(
            _teardown(
                lambda g=gid: bedrock.delete_guardrail(guardrailIdentifier=g),
                "ResourceNotFoundException",
            )
        )
        deadline = time.monotonic() + 120
        while True:
            status = bedrock.get_guardrail(guardrailIdentifier=gid)["status"]
            if status == "READY":
                return gid
            assert status != "FAILED", "guardrail reached FAILED"
            assert time.monotonic() < deadline, f"guardrail still {status!r} after 120 s"
            time.sleep(2)

    def apply(gid: str):
        return rt.apply_guardrail(
            guardrailIdentifier=gid,
            guardrailVersion="DRAFT",
            source="INPUT",
            content=[{"text": {"text": f"the word is {_TRIGGER}"}}],
        )

    first = create()
    live = apply(first)
    assert live["action"] == "GUARDRAIL_INTERVENED", f"live guardrail did not intervene: {live['action']!r}"

    bedrock.delete_guardrail(guardrailIdentifier=first)
    # Deletion finishes in the background; wait through any interim answer for the terminal one.
    deadline = time.monotonic() + 120
    while True:
        try:
            apply(first)
            got = None
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
        if got == ("ValidationException", _MISSING):
            break
        assert time.monotonic() < deadline, f"ApplyGuardrail after delete still answers {got!r}"
        time.sleep(2)

    gone = ("ResourceNotFoundException", "This guardrail does not exist.")
    got = _refusal(lambda: bedrock.get_guardrail(guardrailIdentifier=first))
    assert got == gone, f"GetGuardrail after delete answered {got!r}"
    got = _refusal(lambda: bedrock.update_guardrail(guardrailIdentifier=first, name=name, **spec))
    assert got == gone, f"UpdateGuardrail after delete answered {got!r}"

    second = create()
    assert second != first, "a re-created guardrail should get a fresh identifier"
    again = apply(second)
    assert again["action"] == "GUARDRAIL_INTERVENED", (
        f"the re-created guardrail did not intervene: {again['action']!r}"
    )
    got = _refusal(lambda: apply(first))
    assert got == ("ValidationException", _MISSING), (
        f"the deleted id answered {got!r} after its name was reused"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
