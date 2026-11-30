"""alarm-period-not-a-multiple-of-sixty-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "alarm-period-not-a-multiple-of-sixty-rejected"
GROUP = "alarm-validation"
SERVICES = ["cloudwatch"]


@tags("axis:rejection", "cap:c1", "concern:metrics", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A standard-resolution Period=45 is rejected ValidationError, with the exact message, and
    nothing is stored. Period=1800 (a multiple of 60 other than 60 itself) and the
    high-resolution Period=30 both round-trip, so the rule is period % 60 == 0, not an allow-list.
    """
    cw = ctx.client("cloudwatch")
    cluster = ctx.unique_name("sim2real-rshealth-")
    name, short = f"{cluster}-HealthStatus-Leader", f"{cluster}-HealthStatus-Leader-30s"
    base = dict(
        Namespace="AWS/Redshift", MetricName="HealthStatus",
        Dimensions=[{"Name": "ClusterIdentifier", "Value": cluster},
                    {"Name": "NodeID", "Value": "Leader"}],
        Statistic="Average", EvaluationPeriods=1, DatapointsToAlarm=1, Threshold=1.0,
        ComparisonOperator="LessThanThreshold", ActionsEnabled=False, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=[name, short]))

    code, message = _error(lambda: cw.put_metric_alarm(AlarmName=name, Period=45, **base))
    assert code == "ValidationError", f"Period=45 should be ValidationError, got {code!r}"
    assert message == "Period must be 10, 20, 30 or a multiple of 60", message
    assert cw.describe_alarms(AlarmNames=[name])["MetricAlarms"] == [], (
        "the rejected alarm must not be stored"
    )

    cw.put_metric_alarm(AlarmName=name, Period=1800, **base)
    cw.put_metric_alarm(AlarmName=short, Period=30, **base)
    got = {a["AlarmName"]: a["Period"]
           for a in cw.describe_alarms(AlarmNames=[name, short])["MetricAlarms"]}
    assert got == {name: 1800, short: 30}, f"the accepted alarms describe with periods {got!r}"


#: Every alarm this check creates carries this tag.
_TAGS = [{"Key": "sim2real", "Value": CHECK}]


def _error(fn):
    """The AWS (code, message) of a call that must fail; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
