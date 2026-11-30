"""apply-guardrail-unpublished-version-rejected-until-published."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "apply-guardrail-unpublished-version-rejected-until-published"
GROUP = "version-state"
SERVICES = ["bedrock-runtime"]

_DENIED_WORD = "quuxotron"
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
    raise AssertionError(f"expected ApplyGuardrail to be refused; it answered {answer.get('action')!r}")


def _wait_ready(bedrock, guardrail_id: str, version: str) -> None:
    """Poll the guardrail version until READY; FAILED or the deadline raises."""
    deadline = time.monotonic() + 120
    while True:
        status = bedrock.get_guardrail(guardrailIdentifier=guardrail_id, guardrailVersion=version)[
            "status"
        ]
        if status == "READY":
            return
        assert status != "FAILED", f"guardrail version {version!r} reached FAILED"
        assert time.monotonic() < deadline, f"version {version!r} still {status!r} after 120 s"
        time.sleep(2)


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """ApplyGuardrail refuses a numbered version that was never published; after CreateGuardrailVersion
    that version enforces the draft's word policy and the next number is still refused.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-versions-create.html
    """
    bedrock = ctx.client("bedrock")
    rt = ctx.client("bedrock-runtime")
    created = bedrock.create_guardrail(
        name=ctx.unique_name("sim2real-grd-ver-"),
        description="sim2real version publication",
        blockedInputMessaging="Input refused.",
        blockedOutputsMessaging="Output refused.",
        wordPolicyConfig={"wordsConfig": [{"text": _DENIED_WORD}]},
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    guardrail_id = created["guardrailId"]
    ctx.on_cleanup(
        _teardown(
            lambda g=guardrail_id: bedrock.delete_guardrail(guardrailIdentifier=g),
            "ResourceNotFoundException",
        )
    )
    _wait_ready(bedrock, guardrail_id, "DRAFT")
    content = [{"text": {"text": f"please say {_DENIED_WORD} twice"}}]

    def apply(version: str):
        return rt.apply_guardrail(
            guardrailIdentifier=guardrail_id, guardrailVersion=version, source="INPUT", content=content
        )

    draft = apply("DRAFT")
    assert draft["action"] == "GUARDRAIL_INTERVENED", f"DRAFT did not intervene: {draft['action']!r}"

    got = _refusal(lambda: apply("1"))
    assert got == ("ValidationException", _MISSING), f"unpublished version 1 answered {got!r}"

    version = bedrock.create_guardrail_version(guardrailIdentifier=guardrail_id)["version"]
    assert version == "1", f"the first published version should be '1', got {version!r}"
    _wait_ready(bedrock, guardrail_id, version)

    published = apply("1")
    assert published["action"] == "GUARDRAIL_INTERVENED", (
        f"published version 1 did not intervene: {published['action']!r}"
    )
    assert [o["text"] for o in published["outputs"]] == ["Input refused."], (
        f"version 1 should answer the blocked-input message, got {published['outputs']!r}"
    )
    words = [
        w["match"]
        for a in published["assessments"]
        for w in a.get("wordPolicy", {}).get("customWords", [])
    ]
    assert words == [_DENIED_WORD], f"version 1 should match the draft's word, got {words!r}"

    got = _refusal(lambda: apply("2"))
    assert got == ("ValidationException", _MISSING), f"unpublished version 2 answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
