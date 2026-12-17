"""mute-rule-and-schedule-rule-cron-field-counts-cross-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mute-rule-and-schedule-rule-cron-field-counts-cross-rejected"
GROUP = "schedule-grammar"
SERVICES = ["cloudwatch", "events"]

# One minute and hour, written in each service's own cron grammar.
_FIVE_FIELD = "cron(17 4 * * *)"
_SIX_FIELD = "cron(17 4 * * ? *)"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """An alarm mute rule takes the five-field cron(Minutes Hours Day-of-month Month Day-of-week)
    and refuses the six-field form, while an EventBridge schedule rule takes the six-field form and
    refuses the five-field one; neither refused call leaves a rule behind.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/alarm-mute-rules.html
    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-scheduled-rule-pattern.html
    """
    cw = ctx.client("cloudwatch")
    events = ctx.client("events")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    alarm = ctx.unique_name("sim2real-xsvc-cronalarm-")
    cw.put_metric_alarm(
        AlarmName=alarm,
        Namespace=ctx.unique_name("sim2real-xsvc-cronns-"),
        MetricName="Depth",
        Statistic="Maximum",
        Period=60,
        EvaluationPeriods=1,
        Threshold=10.0,
        ComparisonOperator="GreaterThanThreshold",
        ActionsEnabled=False,
        Tags=tag,
    )
    ctx.on_cleanup(_teardown(lambda a=alarm: cw.delete_alarms(AlarmNames=[a]), "ResourceNotFound"))

    # The mute rule accepts the five-field form and stores it as sent.
    mute_ok = ctx.unique_name("sim2real-xsvc-mute5-")
    cw.put_alarm_mute_rule(
        Name=mute_ok,
        Rule={"Schedule": {"Expression": _FIVE_FIELD, "Duration": "PT1H", "Timezone": "UTC"}},
        MuteTargets={"AlarmNames": [alarm]},
        Tags=tag,
    )
    ctx.on_cleanup(_teardown(lambda n=mute_ok: cw.delete_alarm_mute_rule(AlarmMuteRuleName=n),
                             "ResourceNotFoundException"))
    stored = cw.get_alarm_mute_rule(AlarmMuteRuleName=mute_ok)["Rule"]["Schedule"]["Expression"]
    assert stored == _FIVE_FIELD, f"mute rule stored {stored!r}, expected {_FIVE_FIELD!r}"

    # The mute rule refuses EventBridge's six-field form and creates nothing.
    mute_bad = ctx.unique_name("sim2real-xsvc-mute6-")
    got = _refusal(lambda: cw.put_alarm_mute_rule(
        Name=mute_bad,
        Rule={"Schedule": {"Expression": _SIX_FIELD, "Duration": "PT1H", "Timezone": "UTC"}},
        MuteTargets={"AlarmNames": [alarm]},
        Tags=tag,
    ))
    ctx.on_cleanup(_teardown(lambda n=mute_bad: cw.delete_alarm_mute_rule(AlarmMuteRuleName=n),
                             "ResourceNotFoundException"))
    assert got == ("ValidationError",
                   "The Alarm Mute Rule Schedule expression provided is not valid"), (
        f"a six-field cron mute rule was answered {got!r}"
    )
    absent = _refusal(lambda: cw.get_alarm_mute_rule(AlarmMuteRuleName=mute_bad))
    # AWS answers this not-found with an empty message.
    assert absent == ("ResourceNotFoundException", ""), (
        f"reading the refused mute rule gave {absent!r}"
    )

    # EventBridge accepts the six-field form; DISABLED, so the schedule never fires.
    sched_ok = ctx.unique_name("sim2real-xsvc-sched6-")
    events.put_rule(Name=sched_ok, ScheduleExpression=_SIX_FIELD, State="DISABLED", Tags=tag)
    ctx.on_cleanup(_teardown(lambda n=sched_ok: events.delete_rule(Name=n),
                             "ResourceNotFoundException"))
    described = events.describe_rule(Name=sched_ok)
    assert described.get("ScheduleExpression") == _SIX_FIELD, (
        f"schedule rule stored {described.get('ScheduleExpression')!r}, expected {_SIX_FIELD!r}"
    )

    # EventBridge refuses the mute rule's five-field form and creates nothing.
    sched_bad = ctx.unique_name("sim2real-xsvc-sched5-")
    got = _refusal(lambda: events.put_rule(
        Name=sched_bad, ScheduleExpression=_FIVE_FIELD, State="DISABLED", Tags=tag
    ))
    ctx.on_cleanup(_teardown(lambda n=sched_bad: events.delete_rule(Name=n),
                             "ResourceNotFoundException"))
    assert got == ("ValidationException", "Parameter ScheduleExpression is not valid."), (
        f"a five-field cron schedule rule was answered {got!r}"
    )
    absent = _refusal(lambda: events.describe_rule(Name=sched_bad))
    assert absent == ("ResourceNotFoundException",
                      f"Rule {sched_bad} does not exist on EventBus default."), (
        f"reading the refused schedule rule gave {absent!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
