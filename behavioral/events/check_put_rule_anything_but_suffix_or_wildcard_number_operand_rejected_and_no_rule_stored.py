"""put-rule-anything-but-suffix-or-wildcard-number-operand-rejected-and-no-rule-stored."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-rule-anything-but-suffix-or-wildcard-number-operand-rejected-and-no-rule-stored"
GROUP = "event-pattern-grammar"
SERVICES = ["events"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the error ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutRule refuses an `anything-but` `suffix` or `wildcard` whose operand is a number, stores
    no rule under that name, and accepts the same rule with the operand as a string.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")
    bus = ctx.unique_name("sim2real-abnum-bus-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    cases = [
        ("suffix", 5, "5", "prefix/suffix match pattern must be a string"),
        ("wildcard", 5, "5*", "Unsupported anything-but pattern: wildcard"),
    ]
    for matcher, bad, good, reason in cases:
        name = ctx.unique_name(f"sim2real-abnum-{matcher}-")
        ctx.on_cleanup(_teardown(lambda n=name: events.delete_rule(Name=n, EventBusName=bus),
                                 "ResourceNotFoundException"))
        refused = json.dumps({"detail": {"file": [{"anything-but": {matcher: bad}}]}})
        code, message = _refusal(lambda n=name, p=refused: events.put_rule(
            Name=n, EventBusName=bus, EventPattern=p, State="ENABLED",
            Tags=[{"Key": "sim2real", "Value": CHECK}]))
        assert code == "InvalidEventPatternException", (
            f"anything-but {matcher} with operand {bad!r}: code {code!r}, expected InvalidEventPatternException"
        )
        # The first line states the reason; the parser position in the pattern text follows it.
        head = message.partition("\n")[0]
        assert head == f"Event pattern is not valid. Reason: {reason}", (
            f"anything-but {matcher} with operand {bad!r}: message {message!r} does not state {reason!r}"
        )

        absent, missing = _refusal(lambda n=name: events.describe_rule(Name=n, EventBusName=bus))
        assert absent == "ResourceNotFoundException", (
            f"after the refusal DescribeRule gave {absent!r}, expected ResourceNotFoundException"
        )
        assert missing.partition(" on EventBus ")[0] == f"Rule {name} does not exist", (
            f"after the refusal DescribeRule said {missing!r}, expected it to name the missing rule"
        )

        accepted = json.dumps({"detail": {"file": [{"anything-but": {matcher: good}}]}})
        arn = events.put_rule(Name=name, EventBusName=bus, EventPattern=accepted, State="ENABLED",
                              Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
        want_arn = f"arn:aws:events:{ctx.region}:{ctx.account}:rule/{bus}/{name}"
        assert arn == want_arn, f"the string-operand rule's ARN is {arn!r}, expected {want_arn!r}"
        stored = events.describe_rule(Name=name, EventBusName=bus)
        assert json.loads(stored["EventPattern"]) == json.loads(accepted), (
            f"the stored pattern is {stored['EventPattern']!r}, expected {accepted!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
