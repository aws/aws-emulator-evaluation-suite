"""refarch-sftp-put-metric-alarm-rejected-update-leaves-existing-config-unchanged."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-sftp-put-metric-alarm-rejected-update-leaves-existing-config-unchanged"
GROUP = "alarm-validation"
SERVICES = ['cloudwatch']


@tags("axis:rejection", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A rejected re-put on an already-existing alarm leaves its config, configuration timestamp
    and ConfigurationUpdate history completely untouched, while a validated re-put appends to all
    three: validation runs before any mutation, not as a partial overwrite."""
    namespace = _namespace(ctx)
    name = _make_alarm(ctx, namespace, TreatMissingData="notBreaching")
    before = _alarm(ctx, name)
    before_history = _await_config_history(ctx, name, at_least=1)

    bad = "sometimes"
    got = _error(lambda: ctx.client("cloudwatch").put_metric_alarm(
        AlarmName=name, MetricName="SftpErrors", Namespace=namespace, Statistic="Sum",
        Period=60, EvaluationPeriods=1, Threshold=1.0,
        ComparisonOperator="GreaterThanOrEqualToThreshold", TreatMissingData=bad))
    assert got == ("ValidationError", (
        f"The value {bad} is not supported for TreatMissingData parameter. "
        "Supported values are [breaching, notBreaching, ignore, missing]."
    )), f"an unsupported TreatMissingData value raised {got!r}"

    # The rejected re-put must not have mutated the alarm it was aimed at: same config,
    # same configuration timestamp — nothing short of full validation ran.
    after = _alarm(ctx, name)
    assert after["TreatMissingData"] == before["TreatMissingData"] == "notBreaching", (
        f"the rejected update changed TreatMissingData: {before['TreatMissingData']!r} -> "
        f"{after['TreatMissingData']!r}"
    )
    assert after["AlarmConfigurationUpdatedTimestamp"] == before["AlarmConfigurationUpdatedTimestamp"], (
        f"the rejected update still advanced the configuration timestamp: "
        f"{before['AlarmConfigurationUpdatedTimestamp']!r} -> {after['AlarmConfigurationUpdatedTimestamp']!r}"
    )

    # Rejected before any mutation also means rejected before the ConfigurationUpdate history
    # write: the rejected re-put appended nothing, checked right away since a synchronously
    # validated-and-refused request never enters the async history pipeline at all.
    after_history = _config_history(ctx, name)
    assert after_history == before_history, (
        f"the rejected update changed the alarm's ConfigurationUpdate history: "
        f"{before_history!r} -> {after_history!r}"
    )

    # The control: the same request with a supported value really does replace it, and this time
    # the history DOES grow -- proving the absence above was the rejection, not a broken run.
    ctx.client("cloudwatch").put_metric_alarm(
        AlarmName=name, MetricName="SftpErrors", Namespace=namespace, Statistic="Sum",
        Period=60, EvaluationPeriods=1, Threshold=1.0,
        ComparisonOperator="GreaterThanOrEqualToThreshold", TreatMissingData="ignore")
    assert _alarm(ctx, name)["TreatMissingData"] == "ignore", (
        f"the supported value did not round-trip: {_alarm(ctx, name)!r}"
    )
    _await_config_history(ctx, name, at_least=len(before_history) + 1)


def _namespace(ctx) -> str:
    """A tokenised namespace: two runs publishing into one namespace would read each other's
    datapoints as their own."""
    return "SFTP/Transfer/" + ctx.unique_name("sim2real-refarch-sftp-")


def _make_alarm(ctx, namespace: str, **overrides) -> str:
    """The alarm: Sum of SftpErrors >= 1 over one period, with NO actions attached."""
    cw = ctx.client("cloudwatch")
    name = ctx.unique_name("sim2real-refarch-sftp-alarm-")
    params = {
        "AlarmName": name,
        "AlarmDescription": "Alarm when SFTP transfer errors exceed threshold",
        "MetricName": "SftpErrors",
        "Namespace": namespace,
        "Statistic": "Sum",
        "Period": 60,
        "EvaluationPeriods": 1,
        "Threshold": 1.0,
        "ComparisonOperator": "GreaterThanOrEqualToThreshold",
        "TreatMissingData": "notBreaching",
    }
    params.update(overrides)
    cw.put_metric_alarm(Tags=[{"Key": "sim2real-check", "Value": CHECK}], **params)
    ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=[name]))
    return name


def _alarm(ctx, name: str) -> dict:
    """The one alarm, read through the paginator: the account is shared and page one is not the answer."""
    for page in ctx.client("cloudwatch").get_paginator("describe_alarms").paginate(
            AlarmNames=[name]):
        for item in page.get("MetricAlarms") or []:
            if item["AlarmName"] == name:
                return item
    raise AssertionError(f"alarm {name!r} is not reported by DescribeAlarms at all")


def _config_history(ctx, name: str) -> list[dict]:
    """Every ConfigurationUpdate history item for the alarm, oldest first, paginated: the pool is
    shared and the history is append-only, so page one is not the whole answer."""
    items: list[dict] = []
    for page in ctx.client("cloudwatch").get_paginator("describe_alarm_history").paginate(
            AlarmName=name, HistoryItemType="ConfigurationUpdate"):
        items.extend(page.get("AlarmHistoryItems") or [])
    items.sort(key=lambda i: i["Timestamp"])
    return items


def _await_config_history(ctx, name: str, *, at_least: int) -> list[dict]:
    """Poll until the alarm has recorded at least `at_least` ConfigurationUpdate items: the write
    lands asynchronously, so a clean PutMetricAlarm response is not proof it already landed."""
    return _poll(lambda: _config_history(ctx, name), lambda items: len(items) >= at_least,
                 timeout_s=30.0, interval_s=2.0,
                 description=f"alarm {name} to record {at_least} ConfigurationUpdate item(s)")


def _poll(probe, predicate, *, timeout_s=30.0, interval_s=2.0, description="condition"):
    """Bounded poll; raises AssertionError quoting the last observation."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; RAISES when the call unexpectedly SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error["Message"]
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, which is the whole claim")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
