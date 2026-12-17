"""composite-alarm-exists-waiter-needs-the-composite-alarm-type-filter."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError, WaiterError

from behavioral_harness import tags

CHECK = "composite-alarm-exists-waiter-needs-the-composite-alarm-type-filter"
GROUP = "alarm-lifecycle"
SERVICES = ["cloudwatch"]

_TAGS = [{"Key": "sim2real", "Value": "composite-exists"}]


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


def _names(cw, names: list[str], **kw) -> dict:
    resp = cw.describe_alarms(AlarmNames=names, **kw)
    return {"metric": sorted(a["AlarmName"] for a in resp["MetricAlarms"]),
            "composite": sorted(a["AlarmName"] for a in resp["CompositeAlarms"])}


def _assert_waiter_gives_up(cw, name: str, **kw) -> None:
    """The CompositeAlarmExists waiter exhausts its attempts on reads listing no composite alarm."""
    try:
        cw.get_waiter("composite_alarm_exists").wait(
            AlarmNames=[name], WaiterConfig={"Delay": 1, "MaxAttempts": 2}, **kw
        )
    except WaiterError as exc:
        last = exc.last_response.get("CompositeAlarms")
        assert last == [], f"the waiter gave up on a response listing {last!r}"
    else:
        raise AssertionError(f"the CompositeAlarmExists waiter succeeded for {name!r} with {kw!r}")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CompositeAlarmExists holds only on a read asking for CompositeAlarm: such a waiter succeeds
    after PutCompositeAlarm while an unfiltered one gives up, and after DeleteAlarms the filtered
    one gives up too while the child metric alarm stays listed.
    """
    cw = ctx.client("cloudwatch")
    child = ctx.unique_name("sim2real-cwex-child-")
    parent = ctx.unique_name("sim2real-cwex-parent-")

    cw.put_metric_alarm(
        AlarmName=child, Namespace=ctx.unique_name("Sim2RealCwex"), MetricName="Lag",
        Statistic="Average", Period=60, EvaluationPeriods=1, Threshold=1.0,
        ComparisonOperator="GreaterThanThreshold", Tags=_TAGS,
    )
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[child]), "ResourceNotFound"))
    cw.put_composite_alarm(AlarmName=parent, AlarmRule=f'ALARM("{child}")', Tags=_TAGS)
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[parent]), "ResourceNotFound"))

    cw.get_waiter("composite_alarm_exists").wait(
        AlarmNames=[parent], AlarmTypes=["CompositeAlarm"], WaiterConfig={"Delay": 2, "MaxAttempts": 30}
    )
    _assert_waiter_gives_up(cw, parent)
    both = _names(cw, [child, parent], AlarmTypes=["CompositeAlarm", "MetricAlarm"])
    assert both == {"metric": [child], "composite": [parent]}, f"typed read returned {both!r}"
    default = _names(cw, [child, parent])
    assert default == {"metric": [child], "composite": []}, (
        f"a read without AlarmTypes must list metric alarms only, got {default!r}"
    )

    cw.delete_alarms(AlarmNames=[parent])
    deadline = time.monotonic() + 60.0
    while (left := _names(cw, [child, parent], AlarmTypes=["CompositeAlarm", "MetricAlarm"])) != {
        "metric": [child], "composite": []
    }:
        if time.monotonic() > deadline:
            raise AssertionError(f"after deleting the composite the typed read is {left!r}")
        time.sleep(2)

    _assert_waiter_gives_up(cw, parent, AlarmTypes=["CompositeAlarm"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
