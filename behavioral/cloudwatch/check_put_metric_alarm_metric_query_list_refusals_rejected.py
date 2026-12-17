"""put-metric-alarm-metric-query-list-refusals-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-metric-alarm-metric-query-list-refusals-rejected"
GROUP = "alarm-validation"
SERVICES = ["cloudwatch"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the listed not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(HTTP status, code, message) of the refusal ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err["Message"]
    raise AssertionError(f"expected the put to be refused, but it succeeded: {result!r}")


def _stat(qid: str, namespace: str, *, returned: bool = True, stat: str = "Sum", period: int = 60) -> dict:
    return {
        "Id": qid,
        "MetricStat": {
            "Metric": {"Namespace": namespace, "MetricName": "Backlog"},
            "Period": period,
            "Stat": stat,
        },
        "ReturnData": returned,
    }


def _alarm(name: str, queries: list, **extra) -> dict:
    params = {
        "AlarmName": name,
        "Metrics": queries,
        "EvaluationPeriods": 1,
        "Threshold": 10.0,
        "ComparisonOperator": "GreaterThanThreshold",
        "Tags": _TAG,
    }
    params.update(extra)
    return params


def _band(name: str, namespace: str, band_returned: bool) -> dict:
    queries = [
        _stat("m1", namespace),
        {"Id": "ad1", "Expression": "ANOMALY_DETECTION_BAND(m1, 2)", "ReturnData": band_returned},
    ]
    params = _alarm(name, queries, ThresholdMetricId="ad1",
                    ComparisonOperator="LessThanLowerOrGreaterThanUpperThreshold")
    del params["Threshold"]
    return params


def _insights(namespace: str) -> list:
    return [{"Id": "q1", "Expression": f'SELECT SUM(Backlog) FROM "{namespace}"', "Period": 60,
             "ReturnData": True}]


def _doubled(namespace: str) -> list:
    return [_stat("m1", namespace, returned=False), {"Id": "e1", "Expression": "m1 * 2", "ReturnData": True}]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutMetricAlarm refuses malformed Metrics lists (Expression with MetricStat, Stat Avg, a duplicate
    Id, an empty list, Period 45, METRICS(), a hidden threshold band, EC2 actions on math or Insights)
    with ValidationError (HTTP 400) and creates no alarm, while each legal neighbour is stored.
    """
    cw = ctx.client("cloudwatch")
    namespace = ctx.unique_name("AlarmEdge/")
    stop = f"arn:aws:automate:{ctx.region}:ec2:stop"
    refused = ctx.unique_name("sim2real-cwq-")
    # Registered first: a target that wrongly accepts any refused put still has that alarm removed.
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[refused]), "ResourceNotFound"))

    both = _stat("m1", namespace)
    both["Expression"] = "SUM(METRICS())"
    cases = {
        "expression-and-metric-stat": _alarm(refused, [both]),
        "stat-avg": _alarm(refused, [_stat("m1", namespace, stat="Avg")]),
        "duplicate-id": _alarm(refused, [_stat("m1", namespace), _stat("m1", namespace, returned=False)]),
        "empty-list": _alarm(refused, []),
        "period-45": _alarm(refused, [_stat("m1", namespace, period=45)]),
        "metrics-function": _alarm(refused, [_stat("m1", namespace, returned=False),
                                             {"Id": "e1", "Expression": "METRICS()", "ReturnData": True}]),
        "hidden-threshold-band": _band(refused, namespace, False),
        "ec2-action-one-insights-query": _alarm(refused, _insights(namespace), AlarmActions=[stop]),
        "ec2-action-two-queries": _alarm(refused, _doubled(namespace), AlarmActions=[stop]),
    }

    got = {}
    for case, params in cases.items():
        got[case] = _refusal(lambda p=params: cw.put_metric_alarm(**p))
        left = cw.describe_alarms(AlarmNames=[refused])["MetricAlarms"]
        assert left == [], f"the refused {case} put left {len(left)} alarm(s) behind"
    invalid = (400, "ValidationError", "Invalid metrics list")
    ec2 = (400, "ValidationError", "EC2 actions are not available for Metric Math monitors.")
    assert got == {
        "expression-and-metric-stat": (
            400, "ValidationError",
            "The parameters MetricDataQuery Expression and MetricStat are mutually exclusive"
            " and you have specified both."),
        "stat-avg": invalid,
        "duplicate-id": invalid,
        "empty-list": (400, "ValidationError", "Metrics list must contain at least one metric or expression"),
        "period-45": (400, "ValidationError", "Period must be 10, 20, 30 or a multiple of 60"),
        "metrics-function": (
            400, "ValidationError",
            "Metrics expression that return multi time series are only allowed for MetricsInsights"
            " expression with an ORDER BY clause"),
        "hidden-threshold-band": (
            400, "ValidationError",
            "Metrics list must contain exactly one metric matching the ThresholdMetricId parameter"),
        "ec2-action-one-insights-query": (
            400, "ValidationError",
            "Invalid use of EC2 action. An EC2 action can only be used if the alarm is monitoring an EC2 instance."),
        "ec2-action-two-queries": ec2,
    }, f"refusals were {got!r}"

    controls = {
        "expression-only": _alarm(ctx.unique_name("sim2real-cwq-"), [
            _stat("m1", namespace, returned=False),
            {"Id": "e1", "Expression": "SUM(METRICS())", "ReturnData": True}]),
        "stat-average-period-60": _alarm(ctx.unique_name("sim2real-cwq-"), [_stat("m1", namespace, stat="Average")]),
        "distinct-ids": _alarm(ctx.unique_name("sim2real-cwq-"), [
            _stat("m1", namespace), _stat("m2", namespace, returned=False)]),
        "returned-threshold-band": _band(ctx.unique_name("sim2real-cwq-"), namespace, True),
        "one-expression-no-action": _alarm(ctx.unique_name("sim2real-cwq-"), _insights(namespace)),
        "two-queries-no-action": _alarm(ctx.unique_name("sim2real-cwq-"), _doubled(namespace)),
    }
    for params in controls.values():
        name = params["AlarmName"]
        cw.put_metric_alarm(**params)
        ctx.on_cleanup(_teardown(lambda n=name: cw.delete_alarms(AlarmNames=[n]), "ResourceNotFound"))

    names = [p["AlarmName"] for p in controls.values()]
    stored = {a["AlarmName"]: a for a in cw.describe_alarms(AlarmNames=names)["MetricAlarms"]}
    assert set(stored) == set(names), f"stored {len(stored)} of the {len(names)} legal neighbours"
    ids = {case: [q["Id"] for q in stored[p["AlarmName"]]["Metrics"]] for case, p in controls.items()}
    assert ids == {
        "expression-only": ["m1", "e1"],
        "stat-average-period-60": ["m1"],
        "distinct-ids": ["m1", "m2"],
        "returned-threshold-band": ["m1", "ad1"],
        "one-expression-no-action": ["q1"],
        "two-queries-no-action": ["m1", "e1"],
    }, f"stored query ids were {ids!r}"
    stat = stored[controls["stat-average-period-60"]["AlarmName"]]["Metrics"][0]["MetricStat"]
    assert (stat["Stat"], stat["Period"]) == ("Average", 60), f"stored MetricStat {stat!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
