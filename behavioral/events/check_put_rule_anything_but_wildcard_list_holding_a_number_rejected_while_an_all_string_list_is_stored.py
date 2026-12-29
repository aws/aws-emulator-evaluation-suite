"""put-rule-anything-but-wildcard-list-holding-a-number-rejected-while-an-all-string-list-is-stored."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-rule-anything-but-wildcard-list-holding-a-number-rejected-while-an-all-string-list-is-stored"
GROUP = "event-pattern"
SERVICES = ["events"]

REASON = "Unsupported anything-but pattern: wildcard"
TAGS = [{"Key": "sim2real", "Value": CHECK}]


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo`` and raises on anything but the named not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return go


def _read_rule(events, name: str, bus: str) -> dict:
    """DescribeRule for a rule just put, retried while it is not yet visible (at most 10 reads)."""
    for attempt in range(10):
        try:
            return events.describe_rule(Name=name, EventBusName=bus)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 9:
                raise
        time.sleep(min(2.0, 0.25 * 2 ** attempt))
    raise AssertionError(f"rule {name!r} never became visible")


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _pattern(globs: list) -> str:
    return json.dumps({"source": ["example.storage"],
                       "detail": {"path": [{"anything-but": {"wildcard": globs}}]}})


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutRule refuses an `anything-but` `wildcard` list holding a number beside a glob and stores
    no rule, while the list with that number written as a string glob is stored unchanged.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")
    bus = ctx.unique_name("sim2real-abwn-bus-")
    events.create_event_bus(Name=bus, Tags=TAGS)
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    good = ctx.unique_name("sim2real-abwn-str-")
    good_pattern = _pattern(["*/tmp/*", "7*"])
    events.put_rule(Name=good, EventBusName=bus, EventPattern=good_pattern, State="ENABLED",
                    Tags=TAGS)
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=good, EventBusName=bus),
                             "ResourceNotFoundException"))
    stored = _read_rule(events, good, bus)
    assert json.loads(stored["EventPattern"]) == json.loads(good_pattern), (
        f"the all-string rule reads back as {stored['EventPattern']!r}, not {good_pattern!r}"
    )

    bad = ctx.unique_name("sim2real-abwn-num-")
    bad_pattern = _pattern(["*/tmp/*", 7])
    # Registered before the call so a rule wrongly accepted is still removed.
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=bad, EventBusName=bus),
                             "ResourceNotFoundException"))
    got = _refusal(lambda: events.put_rule(Name=bad, EventBusName=bus, EventPattern=bad_pattern,
                                           State="ENABLED", Tags=TAGS))
    # The parser reports the column just past the bracket that opens the glob list.
    column = bad_pattern.index('["*/tmp/*"') + 2
    expected = ("InvalidEventPatternException",
                f"Event pattern is not valid. Reason: {REASON}\n at [Source: (String)\"{bad_pattern}\";"
                f" line: 1, column: {column}]")
    assert got == expected, f"PutRule with a number in the glob list answered {got!r}, not {expected!r}"

    missing = _refusal(lambda: events.describe_rule(Name=bad, EventBusName=bus))
    want_missing = ("ResourceNotFoundException", f"Rule {bad} does not exist on EventBus {bus}.")
    assert missing == want_missing, (
        f"after the refusal DescribeRule answered {missing!r}, not {want_missing!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
