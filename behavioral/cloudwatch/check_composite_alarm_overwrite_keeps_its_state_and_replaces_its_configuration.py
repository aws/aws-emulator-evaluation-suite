"""composite-alarm-overwrite-keeps-its-state-and-replaces-its-configuration."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "composite-alarm-overwrite-keeps-its-state-and-replaces-its-configuration"
GROUP = "lifecycle"
SERVICES = ["cloudwatch"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _composite(cw, name: str) -> dict:
    found = cw.describe_alarms(AlarmNames=[name], AlarmTypes=["CompositeAlarm"])["CompositeAlarms"]
    assert len(found) == 1, f"DescribeAlarms(CompositeAlarm) listed {len(found)} alarms for one composite"
    return found[0]


def _wait_state(cw, name: str, want: str, ctx) -> dict:
    """Poll the composite until it reports ``want``; raise when the bound runs out."""
    return _poll(cw, name, lambda a: a["StateValue"] == want, f"StateValue {want!r}", ctx)


def _poll(cw, name: str, done, what: str, ctx) -> dict:
    """Poll the composite until ``done(alarm)`` holds; raise when the bound runs out."""
    left = ctx.time_left()
    deadline = time.monotonic() + min(180.0, left - 40.0 if left is not None else 180.0)
    while True:
        alarm = _composite(cw, name)
        if done(alarm):
            return alarm
        if time.monotonic() > deadline:
            raise AssertionError(f"composite never reached {what}; it reads StateValue {alarm['StateValue']!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Re-putting a composite alarm replaces its rule and drops an omitted description; once a child
    change is evaluated under the new rule, the ALARM state and its timestamps are still those from
    before the overwrite.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_PutCompositeAlarm.html
    """
    cw = ctx.client("cloudwatch")

    child = ctx.unique_name("sim2real-behav-cmpow-child-")
    cw.put_metric_alarm(
        AlarmName=child,
        Namespace="Sim2Real/CompositeOverwrite",
        MetricName="Heartbeat",
        Statistic="Sum",
        Period=60,
        EvaluationPeriods=1,
        Threshold=1.0,
        ComparisonOperator="LessThanThreshold",
        # With no datapoints published, breaching keeps the child in ALARM on every evaluation.
        TreatMissingData="breaching",
        ActionsEnabled=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[child]), "ResourceNotFound"))
    cw.set_alarm_state(AlarmName=child, StateValue="ALARM", StateReason="heartbeat missing")

    composite = ctx.unique_name("sim2real-behav-cmpow-")
    first_rule = f'ALARM("{child}")'
    cw.put_composite_alarm(
        AlarmName=composite,
        AlarmRule=first_rule,
        AlarmDescription="pages when the heartbeat stops",
        ActionsEnabled=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[composite]), "ResourceNotFound"))

    # A second composite keeps the first rule; its transition shows the child's change was evaluated.
    control = ctx.unique_name("sim2real-behav-cmpow-ctl-")
    cw.put_composite_alarm(
        AlarmName=control,
        AlarmRule=first_rule,
        ActionsEnabled=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[control]), "ResourceNotFound"))

    before = _wait_state(cw, composite, "ALARM", ctx)
    assert re.fullmatch(r"arn:aws[a-z-]*:cloudwatch:[a-z0-9-]+:\d{12}:alarm:" + re.escape(composite), before["AlarmArn"]), (
        f"the composite's AlarmArn has an unexpected shape: {before['AlarmArn']!r}"
    )
    assert before["AlarmRule"] == first_rule, f"AlarmRule read back as {before['AlarmRule']!r}"
    assert before["AlarmDescription"] == "pages when the heartbeat stops", (
        f"AlarmDescription read back as {before.get('AlarmDescription')!r}"
    )
    control_before = _wait_state(cw, control, "ALARM", ctx)

    second_rule = f'NOT OK("{child}")'
    cw.put_composite_alarm(AlarmName=composite, AlarmRule=second_rule, ActionsEnabled=False)
    replaced = _composite(cw, composite)
    assert replaced["AlarmRule"] == second_rule, f"the overwrite left AlarmRule {replaced['AlarmRule']!r}"
    assert "AlarmDescription" not in replaced, (
        f"an overwrite omitting AlarmDescription kept {replaced['AlarmDescription']!r}"
    )
    assert replaced["AlarmConfigurationUpdatedTimestamp"] > before["AlarmConfigurationUpdatedTimestamp"], (
        f"AlarmConfigurationUpdatedTimestamp did not advance past {before['AlarmConfigurationUpdatedTimestamp']!r}: "
        f"{replaced['AlarmConfigurationUpdatedTimestamp']!r}"
    )
    assert replaced["AlarmArn"] == before["AlarmArn"], "the overwrite gave the composite a different AlarmArn"

    # The child leaves ALARM: the first rule turns false, the second (NOT OK) stays true.
    cw.set_alarm_state(AlarmName=child, StateValue="INSUFFICIENT_DATA", StateReason="heartbeat state reset")
    _poll(
        cw,
        control,
        lambda a: a["StateTransitionedTimestamp"] > control_before["StateTransitionedTimestamp"],
        "a transition after the child left ALARM",
        ctx,
    )

    after = _composite(cw, composite)
    assert after["AlarmRule"] == second_rule, f"AlarmRule read back as {after['AlarmRule']!r} after the evaluation"
    assert after["StateValue"] == "ALARM", (
        f"evaluated under NOT OK with the child out of OK, the composite reads {after['StateValue']!r}"
    )
    assert after["StateTransitionedTimestamp"] == before["StateTransitionedTimestamp"], (
        f"StateTransitionedTimestamp moved from {before['StateTransitionedTimestamp']!r} "
        f"to {after['StateTransitionedTimestamp']!r}"
    )
    assert after["StateUpdatedTimestamp"] == before["StateUpdatedTimestamp"], (
        f"StateUpdatedTimestamp moved from {before['StateUpdatedTimestamp']!r} to {after['StateUpdatedTimestamp']!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
