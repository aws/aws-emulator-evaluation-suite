"""automation-cancelled-when-monitored-alarm-enters-alarm-mid-run."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automation-cancelled-when-monitored-alarm-enters-alarm-mid-run"
GROUP = "alarm-gated-automation"
SERVICES = ["cloudwatch", "ssm"]

_STEPS = 8
_FINISHED = frozenset({"Success", "Failed", "Cancelled", "TimedOut", "CompletedWithSuccess",
                       "CompletedWithFailure", "Exited"})


def _drop(fn, *absent: str):
    """Teardown wrapper: only the resource's own not-found codes are swallowed."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return call


def _status(ssm, execution_id: str) -> dict:
    return ssm.get_automation_execution(AutomationExecutionId=execution_id)["AutomationExecution"]


def _until_finished(ssm, ids: list[str], budget_s: float) -> dict[str, dict]:
    """Poll every execution in ``ids`` until each is terminal; raise if the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        now = {i: _status(ssm, i) for i in ids}
        if all(b["AutomationExecutionStatus"] in _FINISHED for b in now.values()):
            return now
        if time.monotonic() > deadline:
            raise AssertionError(
                f"executions not terminal after {budget_s}s: "
                f"{ {i: b['AutomationExecutionStatus'] for i, b in now.items()}!r}")
        time.sleep(2)


def _until_running(ssm, execution_id: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        st = _status(ssm, execution_id)["AutomationExecutionStatus"]
        if st == "InProgress":
            return
        if st in _FINISHED or time.monotonic() > deadline:
            raise AssertionError(f"execution never reached InProgress; last status {st!r}")
        time.sleep(1)


def _abandon(ssm, execution_id: str) -> None:
    if _status(ssm, execution_id)["AutomationExecutionStatus"] not in _FINISHED:
        ssm.stop_automation_execution(AutomationExecutionId=execution_id, Type="Cancel")
        _until_finished(ssm, [execution_id], 90)


def _step_states(ssm, execution_id: str) -> list[tuple[str, str]]:
    steps = ssm.describe_automation_step_executions(AutomationExecutionId=execution_id)["StepExecutions"]
    return [(s["StepName"], s["StepStatus"]) for s in steps]


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A running automation whose monitored alarm moves to ALARM is cancelled, naming the alarm in
    TriggeredAlarms, while a twin watching an alarm that stays OK runs every step to Success.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-cw-alarm-monitoring.html
    """
    ssm = ctx.client("ssm")
    cw = ctx.client("cloudwatch")
    doc = ctx.unique_name("sim2real-xsvc-midrun-rb-")
    steps = [f"segment{n}" for n in range(_STEPS)]

    ssm.create_document(
        Name=doc, DocumentType="Automation", DocumentFormat="JSON",
        Content=json.dumps({"schemaVersion": "0.3", "mainSteps": [
            {"name": s, "action": "aws:sleep", "inputs": {"Duration": "PT15S"}} for s in steps]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_drop(lambda: ssm.delete_document(Name=doc, Force=True), "InvalidDocument"))

    watched, steady = (ctx.unique_name(f"sim2real-xsvc-midrun-{tag}-") for tag in ("hot", "calm"))
    for name in (watched, steady):
        cw.put_metric_alarm(
            AlarmName=name, Namespace="Sim2Real/MidRun", MetricName="Faults", Statistic="Sum",
            Period=60, EvaluationPeriods=1, Threshold=5, ComparisonOperator="GreaterThanThreshold",
            TreatMissingData="ignore", Tags=[{"Key": "sim2real", "Value": CHECK}])
        ctx.on_cleanup(_drop(lambda n=name: cw.delete_alarms(AlarmNames=[n]), "ResourceNotFound"))
        cw.set_alarm_state(AlarmName=name, StateValue="OK", StateReason="healthy at start")

    hot = ssm.start_automation_execution(
        DocumentName=doc,
        AlarmConfiguration={"IgnorePollAlarmFailure": False, "Alarms": [{"Name": watched}]},
    )["AutomationExecutionId"]
    ctx.on_cleanup(lambda i=hot: _abandon(ssm, i))
    calm = ssm.start_automation_execution(
        DocumentName=doc,
        AlarmConfiguration={"IgnorePollAlarmFailure": False, "Alarms": [{"Name": steady}]},
    )["AutomationExecutionId"]
    ctx.on_cleanup(lambda i=calm: _abandon(ssm, i))
    _until_running(ssm, hot, 60)

    cw.set_alarm_state(AlarmName=watched, StateValue="ALARM", StateReason="breach during the run")
    final = _until_finished(ssm, [hot, calm], 240)

    stopped = final[hot]
    assert stopped["AutomationExecutionStatus"] == "Cancelled", (
        f"the execution whose alarm fired ended {stopped['AutomationExecutionStatus']!r}")
    assert stopped.get("FailureMessage") == "Cancelled due to Alarm(s)", (
        f"FailureMessage was {stopped.get('FailureMessage')!r}")
    assert stopped.get("TriggeredAlarms") == [{"Name": watched, "State": "ALARM"}], (
        f"TriggeredAlarms was {stopped.get('TriggeredAlarms')!r}")
    hot_steps = _step_states(ssm, hot)
    assert [n for n, _ in hot_steps] == steps, f"cancelled execution lists steps {hot_steps!r}"
    assert hot_steps[-1][1] != "Success", f"the last step still ran after the alarm: {hot_steps!r}"
    assert any(s == "Cancelled" for _, s in hot_steps), f"no step was cancelled: {hot_steps!r}"

    ran = final[calm]
    assert ran["AutomationExecutionStatus"] == "Success", (
        f"the twin watching an OK alarm ended {ran['AutomationExecutionStatus']!r}: {ran.get('FailureMessage')!r}")
    assert not ran.get("TriggeredAlarms"), f"twin reports TriggeredAlarms {ran.get('TriggeredAlarms')!r}"
    calm_steps = _step_states(ssm, calm)
    assert calm_steps == [(s, "Success") for s in steps], f"twin steps were {calm_steps!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
