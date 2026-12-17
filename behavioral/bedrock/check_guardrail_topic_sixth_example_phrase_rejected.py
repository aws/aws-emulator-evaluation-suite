"""guardrail-topic-sixth-example-phrase-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "guardrail-topic-sixth-example-phrase-rejected"
GROUP = "guardrails"
SERVICES = ["bedrock"]

_SETTLE_S = 120.0
_TOPIC_NAME = "Comet forecasting"
_PHRASES = [
    "When will the next bright comet appear?",
    "Can you predict where a comet will be next month?",
    "Which comet returns this decade?",
    "How do I forecast a comet tail length?",
    "Is a comet going to be visible from my town?",
    "What is the orbit period of a long period comet?",
]
_OVER_LIMIT = "Number of examples in topic policy exceeds quota limit."
_MESSAGING = {
    "blockedInputMessaging": "Comet questions are not answered here.",
    "blockedOutputsMessaging": "Comet answers are not shown here.",
}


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


def _topics(count: int) -> dict:
    return {"topicsConfig": [{
        "name": _TOPIC_NAME,
        "definition": "Predictions about when and where comets will be seen.",
        "type": "DENY",
        "examples": _PHRASES[:count],
    }]}


def _refusal(fn) -> tuple[str, int, str]:
    """(code, HTTP status, message) of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _settled(bc, gid: str) -> dict:
    """GetGuardrail on the working version until it leaves CREATING or UPDATING; raises at the deadline."""
    deadline = time.monotonic() + _SETTLE_S
    while True:
        got = bc.get_guardrail(guardrailIdentifier=gid)
        if got["status"] not in ("CREATING", "UPDATING"):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"guardrail still {got['status']} after {_SETTLE_S:.0f}s")
        time.sleep(2)


def _listed_names(bc, names: set[str]) -> set[str]:
    """Which of ``names`` ListGuardrails reports, across all pages."""
    seen = set()
    for page in bc.get_paginator("list_guardrails").paginate():
        seen.update(g["name"] for g in page["guardrails"] if g["name"] in names)
    return seen


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A denied topic holds at most five example phrases: five are stored in order, and a sixth
    is refused on CreateGuardrail and on UpdateGuardrail without changing the stored five.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-denied-topics.html
    """
    bc = ctx.client("bedrock")
    tag = [{"key": "sim2real", "value": CHECK}]

    name = ctx.unique_name("sim2real-grex5-")
    made = bc.create_guardrail(name=name, topicPolicyConfig=_topics(5), tags=tag, **_MESSAGING)
    gid = made["guardrailId"]
    ctx.on_cleanup(_teardown(lambda g=gid: bc.delete_guardrail(guardrailIdentifier=g),
                             "ResourceNotFoundException"))
    got = _settled(bc, gid)
    assert got["status"] == "READY", f"the five-phrase guardrail settled in {got['status']!r}"
    stored = got["topicPolicy"]["topics"][0].get("examples")
    assert stored == _PHRASES[:5], f"five example phrases were stored as {stored!r}"

    six = ctx.unique_name("sim2real-grex6-")
    try:
        accepted = bc.create_guardrail(name=six, topicPolicyConfig=_topics(6), tags=tag,
                                       **_MESSAGING)
    except ClientError as exc:
        err = exc.response["Error"]
        refused = (err["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"],
                   err["Message"])
    else:
        ctx.on_cleanup(_teardown(
            lambda g=accepted["guardrailId"]: bc.delete_guardrail(guardrailIdentifier=g),
            "ResourceNotFoundException"))
        raise AssertionError("CreateGuardrail accepted a topic with six example phrases")
    assert refused[:2] == ("ValidationException", 400), (
        f"six phrases on create gave {refused[0]}/{refused[1]}, expected ValidationException/400"
    )
    assert refused[2] == _OVER_LIMIT, f"six phrases on create gave the message {refused[2]!r}"
    present = _listed_names(bc, {name, six})
    assert present == {name}, (
        f"after the refused create ListGuardrails holds the six-phrase name: {six in present}, "
        f"the five-phrase name: {name in present}"
    )

    code, status, message = _refusal(lambda: bc.update_guardrail(
        guardrailIdentifier=gid, name=name, topicPolicyConfig=_topics(6), **_MESSAGING))
    assert (code, status) == ("ValidationException", 400), (
        f"six phrases on update gave {code}/{status}, expected ValidationException/400"
    )
    assert message == _OVER_LIMIT, f"six phrases on update gave the message {message!r}"
    after = _settled(bc, gid)
    kept = after["topicPolicy"]["topics"][0].get("examples")
    assert kept == _PHRASES[:5], f"after the refused update the phrases are {kept!r}"

    bc.update_guardrail(guardrailIdentifier=gid, name=name, topicPolicyConfig=_topics(4),
                        **_MESSAGING)
    trimmed = _settled(bc, gid)
    assert trimmed["status"] == "READY", f"the four-phrase update settled in {trimmed['status']!r}"
    four = trimmed["topicPolicy"]["topics"][0].get("examples")
    assert four == _PHRASES[:4], f"an update to four phrases stored {four!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
