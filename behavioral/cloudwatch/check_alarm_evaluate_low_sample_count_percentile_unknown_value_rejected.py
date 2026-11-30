"""alarm-evaluate-low-sample-count-percentile-unknown-value-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alarm-evaluate-low-sample-count-percentile-unknown-value-rejected"
GROUP = "alarm-validation"
SERVICES = ["cloudwatch"]


@tags("axis:rejection", "cap:c1", "concern:metrics", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutMetricAlarm refuses an EvaluateLowSampleCountPercentile other than evaluate or ignore with
    an exact ValidationError and keeps the stored percentile alarm unchanged; ignore is then accepted.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_PutMetricAlarm.html
    """
    cw = ctx.client("cloudwatch")
    cluster = ctx.unique_name("sim2real-rshealth-")
    name = f"{cluster}-QueryDuration-p90"
    base = dict(
        AlarmName=name, Namespace=ctx.unique_name("Sim2RealLowSample"), MetricName="QueryDuration",
        Dimensions=[{"Name": "ClusterIdentifier", "Value": cluster}], ExtendedStatistic="p90",
        Period=300, EvaluationPeriods=1, DatapointsToAlarm=1, Threshold=5000.0,
        ComparisonOperator="GreaterThanThreshold", ActionsEnabled=False,
    )

    # Positive control: the documented value is accepted and stored.
    cw.put_metric_alarm(EvaluateLowSampleCountPercentile="evaluate", Tags=_TAGS, **base)
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[name]), "ResourceNotFound"))
    before = _alarm(cw, name)
    assert before.get("EvaluateLowSampleCountPercentile") == "evaluate", (
        f"the control stored EvaluateLowSampleCountPercentile="
        f"{before.get('EvaluateLowSampleCountPercentile')!r}, expected 'evaluate'"
    )

    got = _error(lambda: cw.put_metric_alarm(EvaluateLowSampleCountPercentile="sometimes", **base))
    want = (
        "ValidationError",
        "Option sometimes is not supported. Supported options for parameter "
        "EvaluateLowSampleCountPercentile are evaluate and ignore.",
    )
    assert got == want, f"an unknown low-sample policy should be refused as {want!r}, got {got!r}"

    after = _alarm(cw, name)
    assert after.get("EvaluateLowSampleCountPercentile") == "evaluate", (
        f"the refused update changed the stored policy to "
        f"{after.get('EvaluateLowSampleCountPercentile')!r}; a refusal must not partially write"
    )
    assert after["AlarmConfigurationUpdatedTimestamp"] == before["AlarmConfigurationUpdatedTimestamp"], (
        f"the refused update moved AlarmConfigurationUpdatedTimestamp from "
        f"{before['AlarmConfigurationUpdatedTimestamp']!r} to {after['AlarmConfigurationUpdatedTimestamp']!r}"
    )

    # The identical call with the other documented value is accepted.
    cw.put_metric_alarm(EvaluateLowSampleCountPercentile="ignore", **base)
    final = _alarm(cw, name)
    assert final.get("EvaluateLowSampleCountPercentile") == "ignore", (
        f"the accepted update stored {final.get('EvaluateLowSampleCountPercentile')!r}, expected 'ignore'"
    )


#: Every alarm this check creates carries this tag.
_TAGS = [{"Key": "sim2real", "Value": CHECK}]


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; raises itself when the call SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _alarm(cw, name: str) -> dict:
    """The one MetricAlarm named `name`; fails when it is not described exactly once."""
    found = cw.describe_alarms(AlarmNames=[name], AlarmTypes=["MetricAlarm"])["MetricAlarms"]
    assert len(found) == 1, f"alarm {name!r} should be described exactly once, got {found!r}"
    return found[0]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
