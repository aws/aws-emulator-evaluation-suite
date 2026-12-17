"""alarm-exists-waiter-holds-only-while-the-metric-alarm-is-listed."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError, WaiterError

from behavioral_harness import tags

CHECK = "alarm-exists-waiter-holds-only-while-the-metric-alarm-is-listed"
GROUP = "alarm-lifecycle"
SERVICES = ["cloudwatch"]

_FAST = {"Delay": 2, "MaxAttempts": 30}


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


def _by_name(cw, name: str, **kw) -> dict:
    resp = cw.describe_alarms(AlarmNames=[name], **kw)
    return {"metric": [a["AlarmName"] for a in resp["MetricAlarms"]],
            "composite": [a["AlarmName"] for a in resp["CompositeAlarms"]]}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeAlarms by name lists a metric alarm in MetricAlarms only while it exists, so the
    AlarmExists waiter succeeds after PutMetricAlarm and fails after DeleteAlarms.
    """
    cw = ctx.client("cloudwatch")
    name = ctx.unique_name("sim2real-awex-")
    namespace = ctx.unique_name("Sim2RealAwex")

    before = _by_name(cw, name)
    assert before == {"metric": [], "composite": []}, f"an uncreated name was listed: {before!r}"

    cw.put_metric_alarm(
        AlarmName=name, Namespace=namespace, MetricName="Depth", Statistic="Maximum",
        Period=60, EvaluationPeriods=1, Threshold=3.0, ComparisonOperator="GreaterThanThreshold",
        Tags=[{"Key": "sim2real", "Value": "alarm-exists"}],
    )
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[name]), "ResourceNotFound"))

    cw.get_waiter("alarm_exists").wait(AlarmNames=[name], WaiterConfig=_FAST)
    listed = _by_name(cw, name)
    assert listed == {"metric": [name], "composite": []}, f"after create the name read {listed!r}"
    as_composite = _by_name(cw, name, AlarmTypes=["CompositeAlarm"])
    assert as_composite == {"metric": [], "composite": []}, (
        f"a metric alarm leaked into a CompositeAlarm-only read: {as_composite!r}"
    )

    cw.delete_alarms(AlarmNames=[name])
    deadline = time.monotonic() + 60.0
    while (gone := _by_name(cw, name)) != {"metric": [], "composite": []}:
        if time.monotonic() > deadline:
            raise AssertionError(f"the deleted alarm is still listed: {gone!r}")
        time.sleep(2)

    try:
        cw.get_waiter("alarm_exists").wait(AlarmNames=[name], WaiterConfig={"Delay": 1, "MaxAttempts": 2})
    except WaiterError as exc:
        last = exc.last_response.get("MetricAlarms")
        assert last == [], f"the waiter gave up on a response listing {last!r}"
    else:
        raise AssertionError("the AlarmExists waiter succeeded for a deleted alarm")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
