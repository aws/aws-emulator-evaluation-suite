"""put-metric-alarm-unsupported-actions-and-shapes-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-metric-alarm-unsupported-actions-and-shapes-rejected"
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


def _static(name: str, namespace: str) -> dict:
    return {
        "AlarmName": name,
        "Namespace": namespace,
        "MetricName": "QueueDepth",
        "Statistic": "Average",
        "Period": 60,
        "EvaluationPeriods": 1,
        "Threshold": 5.0,
        "ComparisonOperator": "GreaterThanThreshold",
        "Tags": _TAG,
    }


def _stat_query(qid: str, namespace: str, metric: str, returned: bool) -> dict:
    return {
        "Id": qid,
        "MetricStat": {
            "Metric": {"Namespace": namespace, "MetricName": metric},
            "Period": 60,
            "Stat": "Sum",
        },
        "ReturnData": returned,
    }


def _math(name: str, queries: list) -> dict:
    return {
        "AlarmName": name,
        "Metrics": queries,
        "EvaluationPeriods": 1,
        "Threshold": 5.0,
        "ComparisonOperator": "GreaterThanThreshold",
        "Tags": _TAG,
    }


def _stats(namespace: str, count: int) -> list:
    return [_stat_query(f"m{i}", namespace, f"Part{i}", i == 1) for i in range(1, count + 1)]


def _exprs(namespace: str, count: int) -> list:
    exprs = [{"Id": f"e{i}", "Expression": f"m1 * {i}", "ReturnData": i == 1} for i in range(1, count + 1)]
    return [_stat_query("m1", namespace, "Part1", False)] + exprs


def _band(name: str, namespace: str, actions: list) -> dict:
    return {
        "AlarmName": name,
        "Metrics": [
            _stat_query("m1", namespace, "Part1", True),
            {"Id": "ad1", "Expression": "ANOMALY_DETECTION_BAND(m1, 2)", "ReturnData": True},
        ],
        "ThresholdMetricId": "ad1",
        "EvaluationPeriods": 1,
        "ComparisonOperator": "LessThanLowerOrGreaterThanUpperThreshold",
        "AlarmActions": actions,
        "Tags": _TAG,
    }


def _alarm_names(cw, *names: str) -> set:
    found = cw.describe_alarms(AlarmNames=list(names), AlarmTypes=["MetricAlarm"])["MetricAlarms"]
    return {a["AlarmName"] for a in found}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutMetricAlarm refuses an S3 action, Auto Scaling with ThresholdMetricId, 11 metrics or expressions,
    both tag-propagation key lists, a missing Threshold and a non-ASCII Namespace (ValidationError, 400, no
    alarm); each legal neighbour (an SNS action, 10, one list, an ASCII namespace) is stored as sent."""
    cw = ctx.client("cloudwatch")
    region, account = ctx.region, ctx.account
    namespace = ctx.unique_name("AlarmEdge/")
    refused = ctx.unique_name("sim2real-cwv-")
    # Registered first: a target that wrongly accepts any refused put still has that alarm removed.
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[refused]), "ResourceNotFound"))

    bucket_arn = f"arn:aws:s3:::{ctx.unique_name('sim2real-cwv-')}"
    policy_arn = (
        f"arn:aws:autoscaling:{region}:{account}:scalingPolicy:{uuid.uuid4()}:"
        f"autoScalingGroupName/{ctx.unique_name('sim2real-cwv-')}:policyName/scale-out"
    )
    no_threshold = _static(refused, namespace)
    del no_threshold["Threshold"]
    both_lists = {"AlarmTagsPropagation": {"Enabled": True, "IncludedTagKeys": ["team"], "ExcludedTagKeys": ["env"]}}
    cases = {
        "s3-action": {**_static(refused, namespace), "AlarmActions": [bucket_arn]},
        "autoscaling-with-threshold-metric-id": _band(refused, namespace, [policy_arn]),
        "eleven-metric-stats": _math(refused, _stats(namespace, 11)),
        "eleven-expressions": _math(refused, _exprs(namespace, 11)),
        "included-and-excluded-tag-keys": {**_static(refused, namespace), "ActionConfiguration": both_lists},
        "static-operator-without-threshold": no_threshold,
        "non-ascii-namespace": _static(refused, "Métrique/Profondeur"),
    }

    got = {}
    for case, params in cases.items():
        got[case] = _refusal(lambda p=params: cw.put_metric_alarm(**p))
        assert _alarm_names(cw, refused) == set(), f"the refused {case} put left alarm {refused!r} behind"
    assert got == {
        "s3-action": (400, "ValidationError", "Unsupported AWS vendor s3"),
        "autoscaling-with-threshold-metric-id": (
            400, "ValidationError", "autoscaling actions not supported when ThresholdMetricId is set"),
        "eleven-metric-stats": (400, "ValidationError", "Too many metrics in alarm, maximum is 10"),
        "eleven-expressions": (400, "ValidationError", "Too many expressions in alarm, maximum is 10"),
        "included-and-excluded-tag-keys": (
            400, "ValidationError",
            "IncludedTagKeys and ExcludedTagKeys cannot be specified in the same AlarmTagsPropagation"),
        "static-operator-without-threshold": (
            400, "ValidationError", "PutMetricAlarm request should have valid Threshold parameter"),
        "non-ascii-namespace": (400, "ValidationError", "Namespace must not contain Non-ASCII characters."),
    }, f"refusals were {got!r}"

    one_list = {"AlarmTagsPropagation": {"Enabled": True, "IncludedTagKeys": ["team"]}}
    # An SNS topic ARN in the caller's own account: the vendor the s3 action is refused beside.
    topic_arn = f"arn:aws:sns:{region}:{account}:{ctx.unique_name('sim2real-cwv-')}"
    controls = {
        "static": _static(ctx.unique_name("sim2real-cwv-"), namespace),
        "sns-action": {**_static(ctx.unique_name("sim2real-cwv-"), namespace), "AlarmActions": [topic_arn]},
        "band-without-actions": _band(ctx.unique_name("sim2real-cwv-"), namespace, []),
        "ten-metric-stats": _math(ctx.unique_name("sim2real-cwv-"), _stats(namespace, 10)),
        "ten-expressions": _math(ctx.unique_name("sim2real-cwv-"), _exprs(namespace, 10)),
        "included-tag-keys-only": {**_static(ctx.unique_name("sim2real-cwv-"), namespace), "ActionConfiguration": one_list},
    }
    for params in controls.values():
        name = params["AlarmName"]
        cw.put_metric_alarm(**params)
        ctx.on_cleanup(_teardown(lambda n=name: cw.delete_alarms(AlarmNames=[n]), "ResourceNotFound"))

    names = [p["AlarmName"] for p in controls.values()]
    stored = {a["AlarmName"]: a for a in cw.describe_alarms(AlarmNames=names)["MetricAlarms"]}
    assert set(stored) == set(names), f"stored {len(stored)} of the {len(names)} legal neighbours"
    shapes = {
        case: len(stored[p["AlarmName"]].get("Metrics", [])) for case, p in controls.items()
    }
    assert shapes == {
        "static": 0, "sns-action": 0, "band-without-actions": 2, "ten-metric-stats": 10, "ten-expressions": 11,
        "included-tag-keys-only": 0,
    }, f"stored query counts were {shapes!r}"
    plain = stored[controls["static"]["AlarmName"]]
    metric = (plain.get("Namespace"), plain.get("MetricName"))
    assert metric == (namespace, "QueueDepth"), f"static alarm stored metric {metric!r}"
    actions = stored[controls["sns-action"]["AlarmName"]].get("AlarmActions")
    assert actions == [topic_arn], f"sns-action alarm stored AlarmActions {actions!r}"
    band = stored[controls["band-without-actions"]["AlarmName"]]
    assert band.get("ThresholdMetricId") == "ad1", f"band alarm ThresholdMetricId {band.get('ThresholdMetricId')!r}"
    tagged = stored[controls["included-tag-keys-only"]["AlarmName"]].get("ActionConfiguration")
    assert tagged == one_list, f"ActionConfiguration stored as {tagged!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
