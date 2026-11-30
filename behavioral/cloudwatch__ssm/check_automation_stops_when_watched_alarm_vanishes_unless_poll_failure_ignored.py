"""automation-stops-when-watched-alarm-vanishes-unless-poll-failure-ignored."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automation-stops-when-watched-alarm-vanishes-unless-poll-failure-ignored"
GROUP = "alarm-gated-automation"
SERVICES = ["cloudwatch", "ssm"]

_END_STATES = {"Success", "Failed", "Cancelled", "TimedOut", "CompletedWithSuccess",
               "CompletedWithFailure", "Exited"}


def _unless_gone(fn, *codes: str):
    def teardown() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return teardown


def _read(ssm, eid: str) -> dict:
    return ssm.get_automation_execution(AutomationExecutionId=eid)["AutomationExecution"]


def _await_end(ssm, eids: list[str], budget_s: float) -> dict[str, dict]:
    deadline = time.monotonic() + budget_s
    while True:
        snap = {e: _read(ssm, e) for e in eids}
        if all(v["AutomationExecutionStatus"] in _END_STATES for v in snap.values()):
            return snap
        if time.monotonic() > deadline:
            raise AssertionError(f"not terminal after {budget_s}s: "
                                 f"{ {e: v['AutomationExecutionStatus'] for e, v in snap.items()}!r}")
        time.sleep(2)


def _await_progress(ssm, eid: str) -> None:
    deadline = time.monotonic() + 60
    while True:
        st = _read(ssm, eid)["AutomationExecutionStatus"]
        if st == "InProgress":
            return
        if st in _END_STATES or time.monotonic() > deadline:
            raise AssertionError(f"execution did not start running; status {st!r}")
        time.sleep(1)


def _stop_quietly(ssm, eid: str) -> None:
    if _read(ssm, eid)["AutomationExecutionStatus"] not in _END_STATES:
        ssm.stop_automation_execution(AutomationExecutionId=eid, Type="Cancel")
        _await_end(ssm, [eid], 90)


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Deleting the alarm a running automation watches stops it when IgnorePollAlarmFailure is
    false, while the same runbook watching the same alarm with the flag true runs to Success.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-cw-alarm-monitoring.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_AlarmConfiguration.html
    """
    ssm = ctx.client("ssm")
    cw = ctx.client("cloudwatch")
    runbook = ctx.unique_name("sim2real-xsvc-vanish-rb-")
    alarm = ctx.unique_name("sim2real-xsvc-vanish-")
    names = [f"tick{k}" for k in range(8)]

    ssm.create_document(
        Name=runbook, DocumentType="Automation", DocumentFormat="JSON",
        Content=json.dumps({"schemaVersion": "0.3", "mainSteps": [
            {"name": n, "action": "aws:sleep", "inputs": {"Duration": "PT15S"}} for n in names]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_unless_gone(lambda: ssm.delete_document(Name=runbook, Force=True),
                                "InvalidDocument"))

    cw.put_metric_alarm(
        AlarmName=alarm, Namespace="Sim2Real/Vanish", MetricName="Load", Statistic="Average",
        Period=60, EvaluationPeriods=1, Threshold=90, ComparisonOperator="GreaterThanThreshold",
        TreatMissingData="ignore", Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_unless_gone(lambda: cw.delete_alarms(AlarmNames=[alarm]), "ResourceNotFound"))
    cw.set_alarm_state(AlarmName=alarm, StateValue="OK", StateReason="healthy at start")

    started = {}
    for ignore in (False, True):
        eid = ssm.start_automation_execution(
            DocumentName=runbook,
            AlarmConfiguration={"IgnorePollAlarmFailure": ignore, "Alarms": [{"Name": alarm}]},
        )["AutomationExecutionId"]
        ctx.on_cleanup(lambda e=eid: _stop_quietly(ssm, e))
        started[ignore] = eid
    _await_progress(ssm, started[False])

    cw.delete_alarms(AlarmNames=[alarm])
    left = cw.describe_alarms(AlarmNames=[alarm])["MetricAlarms"]
    assert left == [], f"the alarm is still listed after DeleteAlarms: {left!r}"

    end = _await_end(ssm, list(started.values()), 240)
    strict, lenient = end[started[False]], end[started[True]]
    assert strict["AutomationExecutionStatus"] == "Cancelled", (
        f"with IgnorePollAlarmFailure=false and the alarm gone the execution ended "
        f"{strict['AutomationExecutionStatus']!r}: {strict.get('FailureMessage')!r}")
    assert strict.get("FailureMessage") == "Cancelled due to Alarm(s)", (
        f"FailureMessage was {strict.get('FailureMessage')!r}")
    assert strict.get("TriggeredAlarms") == [{"Name": alarm, "State": "UNKNOWN"}], (
        f"an unreadable alarm should be reported in state UNKNOWN: {strict.get('TriggeredAlarms')!r}")
    strict_steps = [s["StepStatus"] for s in ssm.describe_automation_step_executions(
        AutomationExecutionId=started[False])["StepExecutions"]]
    assert strict_steps[-1] != "Success", f"every step ran despite the stop: {strict_steps!r}"

    assert lenient["AutomationExecutionStatus"] == "Success", (
        f"with IgnorePollAlarmFailure=true the execution ended "
        f"{lenient['AutomationExecutionStatus']!r}: {lenient.get('FailureMessage')!r}")
    assert not lenient.get("TriggeredAlarms"), (
        f"the lenient run reports TriggeredAlarms {lenient.get('TriggeredAlarms')!r}")
    lenient_steps = [s["StepStatus"] for s in ssm.describe_automation_step_executions(
        AutomationExecutionId=started[True])["StepExecutions"]]
    assert lenient_steps == ["Success"] * len(names), f"lenient steps were {lenient_steps!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
