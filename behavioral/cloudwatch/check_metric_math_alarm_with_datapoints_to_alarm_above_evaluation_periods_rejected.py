"""metric-math-alarm-with-datapoints-to-alarm-above-evaluation-periods-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metric-math-alarm-with-datapoints-to-alarm-above-evaluation-periods-rejected"
GROUP = "validation"
SERVICES = ['cloudwatch']

#: The verbatim message real AWS returns for a violated M-of-N relation.
_MOFN_MESSAGE = "DatapointsToAlarm must be less than or equal to EvaluationPeriods"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The M-of-N relation (DatapointsToAlarm <= EvaluationPeriods) is enforced the same way on a
    metric-math alarm as on a plain one: 3-of-2 over an expression wrapping a real ALB metric is
    refused with the exact relation message and creates nothing, while 2-of-2 round-trips.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_PutMetricAlarm.html
    """
    cw = ctx.client("cloudwatch")
    tok = ctx.unique_name("sim2real-albos-")
    dims = [{"Name": "TargetGroup", "Value": f"targetgroup/{tok}/0000000000000000"},
            {"Name": "LoadBalancer", "Value": f"app/{tok}/0000000000000000"}]
    bad, good = f"{tok}-m-of-n-bad", f"{tok}-m-of-n-good"
    for n in (bad, good):
        ctx.on_cleanup(_teardown(lambda n=n: cw.delete_alarms(AlarmNames=[n]), "ResourceNotFound"))

    def metrics():
        return [
            {"Id": "unhealthy", "ReturnData": False, "MetricStat": {
                "Metric": {"Namespace": "AWS/ApplicationELB", "MetricName": "UnHealthyHostCount",
                           "Dimensions": dims},
                "Period": 60, "Stat": "Maximum"}},
            {"Id": "e1", "ReturnData": True, "Expression": "unhealthy", "Label": "e1"},
        ]

    error = _error(lambda: cw.put_metric_alarm(
        AlarmName=bad, Metrics=metrics(), DatapointsToAlarm=3, EvaluationPeriods=2,
        Threshold=0.0, ComparisonOperator="GreaterThanThreshold", TreatMissingData="breaching",
        Tags=[{"Key": "sim2real", "Value": CHECK}]))
    assert error.get("Code") == "ValidationError", (
        f"3-of-2 should be ValidationError, got {error.get('Code')!r}"
    )
    assert error.get("Message") == _MOFN_MESSAGE, (
        f"the refusal must name the violated relation, got {error.get('Message')!r}"
    )
    left = cw.describe_alarms(AlarmNames=[bad])["MetricAlarms"]
    assert left == [], f"the refused alarm must not exist, describe returned {left!r}"

    cw.put_metric_alarm(AlarmName=good, Metrics=metrics(), DatapointsToAlarm=2,
                        EvaluationPeriods=2, Threshold=0.0,
                        ComparisonOperator="GreaterThanThreshold", TreatMissingData="breaching",
                        Tags=[{"Key": "sim2real", "Value": CHECK}])
    got = _alarm(cw, good)
    assert (got["DatapointsToAlarm"], got["EvaluationPeriods"]) == (2, 2), (
        f"the 2-of-2 control should round-trip, got {got!r}"
    )
    assert [m["Id"] for m in got["Metrics"]] == ["unhealthy", "e1"], (
        f"the metric-math definition should round-trip in order, got {got.get('Metrics')!r}"
    )


# ===== helpers =====
def _error(fn) -> dict:
    """The botocore error response fn() raises; an unexpected success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` codes are gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _alarm(cw, name):
    found = cw.describe_alarms(AlarmNames=[name], AlarmTypes=["MetricAlarm"])["MetricAlarms"]
    assert len(found) == 1, f"alarm {name!r} should be described exactly once, got {found!r}"
    return found[0]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
