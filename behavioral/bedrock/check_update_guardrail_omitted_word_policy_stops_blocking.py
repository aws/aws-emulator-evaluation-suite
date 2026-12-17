"""update-guardrail-omitted-word-policy-stops-blocking."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-guardrail-omitted-word-policy-stops-blocking"
GROUP = "guardrails"
SERVICES = ["bedrock"]

_SETTLE_S = 120.0
_ENFORCE_S = 60.0
# Made-up tokens, so only the configured word and regex filters can match them.
_WORD = "quillfennick"
_REGEX_NAME = "parcel-code"
_WORD_TEXT = f"Please forward the {_WORD} report to the team."
_REGEX_TEXT = "Please track parcel PX-730415 for me."
_MESSAGING = {
    "blockedInputMessaging": "That request was stopped by policy.",
    "blockedOutputsMessaging": "That reply was stopped by policy.",
}
_REGEX_POLICY = {"regexesConfig": [{
    "name": _REGEX_NAME,
    "description": "internal parcel tracking codes",
    "pattern": "PX-[0-9]{6}",
    "action": "BLOCK",
}]}
_WORD_POLICY = {"wordsConfig": [{"text": _WORD}]}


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


def _settled(bc, gid: str) -> dict:
    """GetGuardrail on the working version until it leaves CREATING or UPDATING; raises at the deadline."""
    deadline = time.monotonic() + _SETTLE_S
    while True:
        got = bc.get_guardrail(guardrailIdentifier=gid)
        if got["status"] not in ("CREATING", "UPDATING"):
            assert got["status"] == "READY", f"the guardrail settled in {got['status']!r}"
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"guardrail still {got['status']} after {_SETTLE_S:.0f}s")
        time.sleep(2)


def _verdict(rt, gid: str, text: str) -> tuple[str, list, list]:
    """ApplyGuardrail on the working version: (action, matched custom words, matched regex names)."""
    out = rt.apply_guardrail(guardrailIdentifier=gid, guardrailVersion="DRAFT", source="INPUT",
                             content=[{"text": {"text": text}}])
    words, regexes = [], []
    for assessment in out["assessments"]:
        words += [w["match"] for w in assessment.get("wordPolicy", {}).get("customWords", [])]
        regexes += [r["name"] for r in
                    assessment.get("sensitiveInformationPolicy", {}).get("regexes", [])]
    return out["action"], words, regexes


def _verdict_reaches(rt, gid: str, text: str, want: tuple) -> tuple[str, list, list]:
    """ApplyGuardrail polled until its verdict on ``text`` equals ``want``.

    Returns the last verdict at the deadline, for the caller to assert on.
    """
    deadline = time.monotonic() + _ENFORCE_S
    while True:
        got = _verdict(rt, gid, text)
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(2)


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """UpdateGuardrail replaces the whole working version: a word policy left out of the update is removed
    and its word stops blocking, while the policy sent again keeps blocking.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_UpdateGuardrail.html
    """
    bc = ctx.client("bedrock")
    rt = ctx.client("bedrock-runtime")
    name = ctx.unique_name("sim2real-grupd-")

    made = bc.create_guardrail(
        name=name, wordPolicyConfig=_WORD_POLICY, sensitiveInformationPolicyConfig=_REGEX_POLICY,
        tags=[{"key": "sim2real", "value": CHECK}], **_MESSAGING,
    )
    gid = made["guardrailId"]
    ctx.on_cleanup(_teardown(lambda g=gid: bc.delete_guardrail(guardrailIdentifier=g),
                             "ResourceNotFoundException"))
    before = _settled(bc, gid)
    stored_words = [w["text"] for w in before.get("wordPolicy", {}).get("words", [])]
    assert stored_words == [_WORD], f"the created guardrail stored words {stored_words!r}"

    first = _verdict(rt, gid, _WORD_TEXT)
    assert first == ("GUARDRAIL_INTERVENED", [_WORD], []), (
        f"before the update the custom word gave {first!r}"
    )
    assert _verdict(rt, gid, _REGEX_TEXT) == ("GUARDRAIL_INTERVENED", [], [_REGEX_NAME]), (
        "before the update the parcel code was not blocked by its regex"
    )

    bc.update_guardrail(guardrailIdentifier=gid, name=name,
                        sensitiveInformationPolicyConfig=_REGEX_POLICY, **_MESSAGING)
    after = _settled(bc, gid)
    assert "wordPolicy" not in after, (
        f"the word policy left out of the update is still stored: {after.get('wordPolicy')!r}"
    )
    regexes = [r["name"] for r in after["sensitiveInformationPolicy"]["regexes"]]
    assert regexes == [_REGEX_NAME], f"the regex policy sent again is stored as {regexes!r}"

    dropped = _verdict_reaches(rt, gid, _WORD_TEXT, ("NONE", [], []))
    assert dropped == ("NONE", [], []), f"after the update the dropped word gave {dropped!r}"
    kept = _verdict(rt, gid, _REGEX_TEXT)
    assert kept == ("GUARDRAIL_INTERVENED", [], [_REGEX_NAME]), (
        f"after the update the regex sent again gave {kept!r}"
    )

    bc.update_guardrail(guardrailIdentifier=gid, name=name, wordPolicyConfig=_WORD_POLICY,
                        sensitiveInformationPolicyConfig=_REGEX_POLICY, **_MESSAGING)
    _settled(bc, gid)
    restored = _verdict_reaches(rt, gid, _WORD_TEXT,
                                ("GUARDRAIL_INTERVENED", [_WORD], []))
    assert restored == ("GUARDRAIL_INTERVENED", [_WORD], []), (
        f"after sending the word policy again the word gave {restored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
