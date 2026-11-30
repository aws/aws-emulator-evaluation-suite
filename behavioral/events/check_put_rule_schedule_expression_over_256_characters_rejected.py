"""put-rule-schedule-expression-over-256-characters-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-rule-schedule-expression-over-256-characters-rejected"
GROUP = "rules"
SERVICES = ["events"]

_MINUTES = ",".join(str(m) for m in range(60))
_HOURS = ",".join(str(h) for h in range(24))
# Two well-formed cron expressions that differ only in their day-of-month list, so the one
# past the bound is refused for its length alone.
_AT_LIMIT = f"cron({_MINUTES} {_HOURS} 1,2,3,4,5,10 * ? *)"
_OVER_LIMIT = f"cron({_MINUTES} {_HOURS} 1,2,3,4,5,6,7 * ? *)"
_SHORT = "cron(15 3 1 * ? *)"


def _error(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _drop_rule(events, name: str) -> None:
    try:
        events.delete_rule(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _length_message(value: str) -> str:
    return (
        f"1 validation error detected: Value '{value}' at 'scheduleExpression' failed to "
        "satisfy constraint: Member must have length less than or equal to 256"
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A schedule expression of exactly 256 characters is stored verbatim, while one of 257 is
    refused both on a new rule, which is then never created, and on an update, which leaves the
    stored schedule untouched.
    """
    assert len(_AT_LIMIT) == 256, f"at-limit expression is {len(_AT_LIMIT)} characters"
    assert len(_OVER_LIMIT) == 257, f"over-limit expression is {len(_OVER_LIMIT)} characters"
    events = ctx.client("events")
    kept = ctx.unique_name("sim2real-sched-len-")
    refused = ctx.unique_name("sim2real-sched-len-x-")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    events.put_rule(Name=kept, ScheduleExpression=_SHORT, State="DISABLED", Tags=tag)
    ctx.on_cleanup(lambda: _drop_rule(events, kept))

    events.put_rule(Name=kept, ScheduleExpression=_AT_LIMIT, State="DISABLED")
    stored = events.describe_rule(Name=kept)
    assert stored.get("ScheduleExpression") == _AT_LIMIT, (
        f"the 256-character schedule was stored as {stored.get('ScheduleExpression')!r}"
    )
    assert stored.get("State") == "DISABLED", f"rule state is {stored.get('State')!r}"

    got = _error(
        lambda: events.put_rule(Name=kept, ScheduleExpression=_OVER_LIMIT, State="DISABLED")
    )
    assert got == ("ValidationException", _length_message(_OVER_LIMIT)), (
        f"updating to a 257-character schedule gave {got!r}"
    )
    after = events.describe_rule(Name=kept)
    assert after.get("ScheduleExpression") == _AT_LIMIT, (
        f"a refused update changed the stored schedule to {after.get('ScheduleExpression')!r}"
    )

    try:
        created = events.put_rule(
            Name=refused, ScheduleExpression=_OVER_LIMIT, State="DISABLED", Tags=tag
        )
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        ctx.on_cleanup(lambda: _drop_rule(events, refused))
        raise AssertionError(f"a 257-character schedule created a rule: {created!r}")
    assert got == ("ValidationException", _length_message(_OVER_LIMIT)), (
        f"creating a rule with a 257-character schedule gave {got!r}"
    )
    missing = _error(lambda: events.describe_rule(Name=refused))
    assert missing == (
        "ResourceNotFoundException",
        f"Rule {refused} does not exist on EventBus default.",
    ), f"reading the refused rule gave {missing!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
