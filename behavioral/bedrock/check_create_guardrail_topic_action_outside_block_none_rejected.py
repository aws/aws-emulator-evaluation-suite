"""create-guardrail-topic-action-outside-block-none-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-guardrail-topic-action-outside-block-none-rejected"
GROUP = "guardrails"
SERVICES = ["bedrock"]

_SETTLE_S = 120.0
_TOPIC_NAME = "Volcano tourism"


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


def _refused_create(ctx, bc, **request) -> tuple[str, int, str]:
    """(code, HTTP status, message) of a refused CreateGuardrail; an accepted one is deleted
    at cleanup and raises."""
    try:
        made = bc.create_guardrail(**request)
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Message"]
    ctx.on_cleanup(_teardown(
        lambda g=made["guardrailId"]: bc.delete_guardrail(guardrailIdentifier=g),
        "ResourceNotFoundException"))
    raise AssertionError(f"CreateGuardrail was expected to be refused but made version "
                         f"{made.get('version')!r}")


def _topic(input_action: str, output_action: str) -> dict:
    return {"topicsConfig": [{
        "name": _TOPIC_NAME,
        "definition": "Advice about visiting active volcanoes and lava fields.",
        "type": "DENY",
        "inputAction": input_action,
        "outputAction": output_action,
    }]}


def _names_present(bc, names: set[str]) -> set[str]:
    """Which of ``names`` ListGuardrails reports, across all pages."""
    seen = set()
    for page in bc.get_paginator("list_guardrails").paginate():
        seen.update(g["name"] for g in page["guardrails"] if g["name"] in names)
    return seen


def _settled(bc, gid: str) -> dict:
    """GetGuardrail on the working version until its status leaves CREATING; raises at the deadline."""
    deadline = time.monotonic() + _SETTLE_S
    while True:
        got = bc.get_guardrail(guardrailIdentifier=gid)
        if got["status"] != "CREATING":
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"guardrail still CREATING after {_SETTLE_S:.0f}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A denied topic's inputAction and outputAction accept only BLOCK or NONE: ANONYMIZE on
    either side is refused and creates nothing, while BLOCK/NONE is stored as sent.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_GuardrailTopicConfig.html
    """
    bc = ctx.client("bedrock")
    base = {
        "blockedInputMessaging": "Volcano questions are out of scope.",
        "blockedOutputsMessaging": "Volcano answers are out of scope.",
        "tags": [{"key": "sim2real", "value": CHECK}],
    }

    good = ctx.unique_name("sim2real-grtopok-")
    made = bc.create_guardrail(name=good, topicPolicyConfig=_topic("BLOCK", "NONE"), **base)
    gid = made["guardrailId"]
    ctx.on_cleanup(_teardown(lambda g=gid: bc.delete_guardrail(guardrailIdentifier=g),
                             "ResourceNotFoundException"))
    got = _settled(bc, gid)
    assert got["status"] == "READY", f"the control guardrail settled in {got['status']!r}"
    topics = got["topicPolicy"]["topics"]
    assert [(t["name"], t["inputAction"], t["outputAction"]) for t in topics] == [
        (_TOPIC_NAME, "BLOCK", "NONE")
    ], f"the control guardrail stored topics {topics!r}"

    bad_in = ctx.unique_name("sim2real-grtopin-")
    bad_out = ctx.unique_name("sim2real-grtopout-")
    refusals = {
        "input": _refused_create(ctx, bc, name=bad_in,
                                 topicPolicyConfig=_topic("ANONYMIZE", "NONE"), **base),
        "output": _refused_create(ctx, bc, name=bad_out,
                                  topicPolicyConfig=_topic("BLOCK", "ANONYMIZE"), **base),
    }
    for side, (code, status, message) in refusals.items():
        assert (code, status) == ("ValidationException", 400), (
            f"ANONYMIZE as the topic {side}Action gave {code}/{status}, "
            "expected ValidationException/400"
        )
        expected = (
            "1 validation error detected: Value at "
            f"'topicPolicyConfig.topicsConfig.1.member.{side}Action' failed to satisfy "
            "constraint: Member must satisfy enum value set: [BLOCK, NONE]"
        )
        assert message == expected, (
            f"ANONYMIZE as the topic {side}Action gave the message {message!r}"
        )

    leaked = _names_present(bc, {good, bad_in, bad_out})
    assert leaked == {good}, (
        f"ListGuardrails holds {len(leaked)} of the three names; only the control should exist, "
        f"control listed: {good in leaked}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
