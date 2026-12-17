"""enable-topic-rule-unknown-rule-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "enable-topic-rule-unknown-rule-rejected"
GROUP = "topic-rules"
SERVICES = ["iot"]


def _drop_unless_gone(iot, rule: str, state: dict):
    """A cleanup deleting ``rule`` unless the check body already deleted it; any error raises."""

    def run_undo() -> None:
        if not state.get("deleted"):
            iot.delete_topic_rule(ruleName=rule)

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _denied_named(got: tuple[str, str], what: str) -> None:
    """Assert the refusal IoT gives for a topic rule name that does not exist."""
    code, message = got
    assert code == "UnauthorizedException", f"{what} answered code {code!r}"
    assert message.startswith("Access to topic rule '") and message.endswith("' was denied"), (
        f"{what} answered message {message!r}"
    )


def _disabled_becomes(iot, rule: str, want: bool, budget_s: float = 60.0) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        got = iot.get_topic_rule(ruleName=rule)["rule"]["ruleDisabled"]
        if got is want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"ruleDisabled stayed {got!r}, expected {want!r} within {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """EnableTopicRule on a rule name that does not exist is refused: a never-created name, and
    the check's own rule once deleted, after Disable and Enable flipped its ruleDisabled flag.
    """
    iot = ctx.client("iot")
    own = ctx.unique_name("sim2real_toggle_")
    ghost = ctx.unique_name("sim2real_ghost_")
    state: dict = {}

    iot.create_topic_rule(
        ruleName=own,
        topicRulePayload={
            "sql": f"SELECT * FROM 'sim2real/{own}'",
            "actions": [],
            "ruleDisabled": False,
        },
        tags=f"sim2real={CHECK}",
    )
    ctx.on_cleanup(_drop_unless_gone(iot, own, state))

    iot.disable_topic_rule(ruleName=own)
    _disabled_becomes(iot, own, True)
    iot.enable_topic_rule(ruleName=own)
    _disabled_becomes(iot, own, False)

    _denied_named(_refusal(lambda: iot.enable_topic_rule(ruleName=ghost)),
                  "enabling a rule that was never created")
    assert iot.get_topic_rule(ruleName=own)["rule"]["ruleDisabled"] is False, (
        "the check's own rule changed state when a different, unknown rule was enabled"
    )

    iot.delete_topic_rule(ruleName=own)
    state["deleted"] = True
    _denied_named(_refusal(lambda: iot.enable_topic_rule(ruleName=own)),
                  "enabling the check's own rule after it was deleted")
    _denied_named(_refusal(lambda: iot.get_topic_rule(ruleName=own)),
                  "reading the check's own rule after it was deleted")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
