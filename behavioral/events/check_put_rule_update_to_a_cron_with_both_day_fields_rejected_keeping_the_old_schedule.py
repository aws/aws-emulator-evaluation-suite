"""put-rule-update-to-a-cron-with-both-day-fields-rejected-keeping-the-old-schedule."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-rule-update-to-a-cron-with-both-day-fields-rejected-keeping-the-old-schedule"
GROUP = "validation"
SERVICES = ["events"]

_MONTHLY = "cron(05 23 27 * ? *)"


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Re-putting an existing scheduled rule with a cron that sets both day-of-month and day-of-week is
    refused and leaves the rule's previous schedule in force; a valid replacement cron is then applied,
    so a bad edit to a live trigger never silently stops or changes it.
    """
    ev = ctx.client("events")
    name = ctx.unique_name("sim2real-ebecs-")
    arn = _rule(ctx, name, ScheduleExpression=_MONTHLY, Description="monthly task")
    before = ev.describe_rule(Name=name)
    assert (before["ScheduleExpression"], before["State"]) == (_MONTHLY, "ENABLED"), (
        f"the rule must start as {(_MONTHLY, 'ENABLED')!r}, got {(before['ScheduleExpression'], before['State'])!r}"
    )

    got = _error(lambda: ev.put_rule(Name=name, ScheduleExpression="cron(05 23 27 * * *)",
                                     Description="monthly task"))
    expected = ("ValidationException", "Parameter ScheduleExpression is not valid.")
    assert got == expected, f"an update to a cron with both day fields must be {expected!r}, got {got!r}"
    kept = ev.describe_rule(Name=name)
    assert (kept["Arn"], kept["ScheduleExpression"], kept["State"], kept.get("Description")) == (
        arn, _MONTHLY, "ENABLED", "monthly task"), (
        f"the refused update must leave the rule as it was, DescribeRule reads "
        f"{(kept['ScheduleExpression'], kept['State'], kept.get('Description'))!r}"
    )
    listed = [(r["Name"], r.get("ScheduleExpression")) for r in ev.list_rules(NamePrefix=name)["Rules"]]
    assert listed == [(name, _MONTHLY)], f"ListRules must still show the old schedule, got {listed!r}"

    # Restore: the same update with `?` in day-of-week is accepted and replaces the schedule.
    moved = "cron(05 23 28 * ? *)"
    again = ev.put_rule(Name=name, ScheduleExpression=moved, Description="monthly task")
    assert again["RuleArn"] == arn, f"a valid update must keep the rule's ARN {arn}, got {again['RuleArn']!r}"
    after = ev.describe_rule(Name=name)["ScheduleExpression"]
    assert after == moved, f"the valid update must apply {moved!r}, DescribeRule reads {after!r}"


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
