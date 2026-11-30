"""put-rule-update-without-pattern-or-schedule-rejected-keeping-the-existing-trigger."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-rule-update-without-pattern-or-schedule-rejected-keeping-the-existing-trigger"
GROUP = "validation"
SERVICES = ["events"]

_MONTHLY = "cron(05 23 27 * ? *)"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutRule replaces a rule whole, so re-putting an existing scheduled rule with only a new Description
    is refused for naming no trigger, and the rule keeps its schedule and description; the same update
    carrying the schedule succeeds, so an edit cannot leave a rule that never fires.
    """
    ev = ctx.client("events")
    name = ctx.unique_name("sim2real-ebecs-")
    arn = _rule(ctx, name, ScheduleExpression=_MONTHLY, Description="with trigger")
    assert ev.describe_rule(Name=name)["ScheduleExpression"] == _MONTHLY, "the scheduled rule must exist first"

    got = _error(lambda: ev.put_rule(Name=name, Description="retitled"))
    expected = ("ValidationException", "Parameter(s) EventPattern or ScheduleExpression must be specified.")
    assert got == expected, f"an update naming no trigger must be {expected!r}, got {got!r}"
    kept = ev.describe_rule(Name=name)
    assert (kept["Arn"], kept["ScheduleExpression"], kept.get("Description"), kept["State"]) == (
        arn, _MONTHLY, "with trigger", "ENABLED"), (
        f"the refused update must leave the rule untouched, DescribeRule reads "
        f"{(kept['ScheduleExpression'], kept.get('Description'), kept['State'])!r}"
    )
    assert "EventPattern" not in kept, f"the refused update must not add a pattern, got {kept.get('EventPattern')!r}"

    # Restore: the same update carrying the schedule is accepted.
    again = ev.put_rule(Name=name, ScheduleExpression=_MONTHLY, Description="retitled")
    assert again["RuleArn"] == arn, f"the valid update must keep the rule's ARN {arn}, got {again['RuleArn']!r}"
    after = ev.describe_rule(Name=name)
    assert (after["ScheduleExpression"], after.get("Description")) == (_MONTHLY, "retitled"), (
        f"the valid update must apply, DescribeRule reads {(after['ScheduleExpression'], after.get('Description'))!r}"
    )


def _error(fn) -> tuple:
    """(code, message) of the ClientError fn() raises; raises if the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded; real AWS refuses it")


def _rule(ctx, name: str, **kwargs) -> str:
    """A rule on the default bus; its cleanup removes every target, then deletes it, and raises on failure."""
    ev = ctx.client("events")
    arn = ev.put_rule(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}], **kwargs)["RuleArn"]

    def drop() -> None:
        try:
            ids = [t["Id"] for t in ev.list_targets_by_rule(Rule=name)["Targets"]]
            if ids:
                ev.remove_targets(Rule=name, Ids=ids)
            ev.delete_rule(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(drop)
    return arn


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
