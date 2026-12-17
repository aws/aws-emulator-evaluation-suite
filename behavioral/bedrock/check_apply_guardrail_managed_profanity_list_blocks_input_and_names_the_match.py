"""apply-guardrail-managed-profanity-list-blocks-input-and-names-the-match."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "apply-guardrail-managed-profanity-list-blocks-input-and-names-the-match"
GROUP = "word-policy"
SERVICES = ["bedrock"]

_SAID_NO = "This request cannot be processed as written."
_ANSWER_NO = "This answer was withheld."
_PROFANE = "shit"
_DIRTY = f"The printer jammed again, {_PROFANE}, so the report is late."
_CLEAN = "The printer jammed again, sadly, so the report is late."


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; any error other than the named not-found codes raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ready(bc, gid: str, budget_s: float = 120.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        got = bc.get_guardrail(guardrailIdentifier=gid)
        if got["status"] == "READY":
            return got
        assert got["status"] != "FAILED", f"guardrail creation failed: {got.get('failureRecommendations')!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"guardrail still {got['status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _gone(ctx, bc, gid: str) -> None:
    """Delete the guardrail and wait, within the cleanup time left, until it no longer reads."""
    bc.delete_guardrail(guardrailIdentifier=gid)
    left = ctx.time_left()
    deadline = time.monotonic() + (45.0 if left is None else max(5.0, min(45.0, left - 5.0)))
    while time.monotonic() < deadline:
        try:
            bc.get_guardrail(guardrailIdentifier=gid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise RuntimeError("guardrail still readable at the end of the cleanup wait after its delete")


def _managed_hits(resp: dict) -> list[tuple]:
    """Every managed-word finding across the response's assessments, as (type, match, action)."""
    hits = []
    for assessment in resp["assessments"]:
        for w in (assessment.get("wordPolicy") or {}).get("managedWordLists", []):
            hits.append((w["type"], w["match"], w["action"]))
    return hits


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A guardrail with the managed profanity list blocks an input holding a profane word, answers
    its own blocked-input message and names the word as a PROFANITY match; clean text passes.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-word-filters.html
    """
    bc = ctx.client("bedrock")
    rt = ctx.client("bedrock-runtime")

    gid = bc.create_guardrail(
        name=ctx.unique_name("sim2real-profanity-"),
        description="sim2real managed word list",
        blockedInputMessaging=_SAID_NO,
        blockedOutputsMessaging=_ANSWER_NO,
        wordPolicyConfig={"managedWordListsConfig": [{"type": "PROFANITY"}]},
        tags=[{"key": "sim2real", "value": CHECK}],
    )["guardrailId"]
    ctx.on_cleanup(_teardown(lambda: _gone(ctx, bc, gid), "ResourceNotFoundException"))
    stored = _ready(bc, gid)
    lists = [m["type"] for m in stored["wordPolicy"]["managedWordLists"]]
    assert lists == ["PROFANITY"], f"GetGuardrail lists managed word lists {lists!r}"

    clean = rt.apply_guardrail(
        guardrailIdentifier=gid, guardrailVersion="DRAFT", source="INPUT",
        content=[{"text": {"text": _CLEAN}}],
    )
    assert clean["action"] == "NONE", f"clean input drew action {clean['action']!r}"
    assert _managed_hits(clean) == [], f"clean input drew managed-word findings {_managed_hits(clean)!r}"

    dirty = rt.apply_guardrail(
        guardrailIdentifier=gid, guardrailVersion="DRAFT", source="INPUT",
        content=[{"text": {"text": _DIRTY}}],
    )
    assert dirty["action"] == "GUARDRAIL_INTERVENED", f"profane input drew action {dirty['action']!r}"
    said = [o["text"] for o in dirty["outputs"]]
    assert said == [_SAID_NO], f"the blocked input answered {said!r}, not its blocked-input message"
    hits = _managed_hits(dirty)
    assert hits == [("PROFANITY", _PROFANE, "BLOCKED")], f"managed-word findings were {hits!r}"
    custom = [w for a in dirty["assessments"] for w in (a.get("wordPolicy") or {}).get("customWords", [])]
    assert custom == [], f"a guardrail with no custom words reported custom matches {custom!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
