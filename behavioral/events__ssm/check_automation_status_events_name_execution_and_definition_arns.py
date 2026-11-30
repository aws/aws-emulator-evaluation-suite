"""automation-status-events-name-execution-and-definition-arns."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automation-status-events-name-execution-and-definition-arns"
GROUP = "ssm-events"
SERVICES = ["events", "ssm"]

_EXECUTION_TYPE = "EC2 Automation Execution Status-change Notification"
_STEP_TYPE = "EC2 Automation Step Status-change Notification"
_TERMINAL = {"Success", "Failed", "TimedOut", "Cancelled"}
_RUN_WAIT_S = 120
_EVENT_WAIT_S = 420
_ROUND_WAIT_S = 120
_RUNS = 3

_RUNBOOK = {
    "schemaVersion": "0.3",
    "description": "Pauses for one second.",
    "mainSteps": [{"name": "holdBriefly", "action": "aws:sleep", "inputs": {"Duration": "PT1S"}}],
}


def _swallow_missing(fn, *missing: str):
    """Teardown wrapper: re-raise anything but the resource's own not-found codes."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _cap(ctx, want_s: float) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(15.0, min(want_s, left - 40.0))


def _execution_status(ssm, execution_id: str) -> str:
    got = ssm.get_automation_execution(AutomationExecutionId=execution_id)
    return got["AutomationExecution"]["AutomationExecutionStatus"]


def _stop_if_running(ssm, execution_id: str) -> None:
    """Stop the execution when it has not finished, then wait for a terminal status."""
    if _execution_status(ssm, execution_id) in _TERMINAL:
        return
    ssm.stop_automation_execution(AutomationExecutionId=execution_id)
    for _ in range(10):
        if _execution_status(ssm, execution_id) in _TERMINAL:
            return
        time.sleep(2)
    raise AssertionError("the automation execution did not reach a terminal status after Stop")


def _finish(ctx, ssm, execution_id: str) -> str:
    """Poll the execution until it reaches a terminal status and return that status."""
    run_deadline = time.monotonic() + _cap(ctx, _RUN_WAIT_S)
    while True:
        status = _execution_status(ssm, execution_id)
        if status in _TERMINAL:
            return status
        if time.monotonic() > run_deadline:
            raise AssertionError(f"the execution was still {status!r} when the wait ran out")
        time.sleep(2)


def _complete_runs(got: list[dict]) -> set:
    """Executions with both a Success execution event and at least one step event."""
    finished = {e["detail"].get("ExecutionId") for e in got
                if e["detail-type"] == _EXECUTION_TYPE and e["detail"].get("Status") == "Success"}
    stepped = {e["detail"].get("ExecutionId") for e in got if e["detail-type"] == _STEP_TYPE}
    return finished & stepped


@tags("axis:happy-path", "cap:c3", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """Every Automation execution and step status-change event for a runbook's run lists both
    the automation-execution ARN and the automation-definition ARN with its version.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/monitoring-systems-manager-event-examples.html
    """
    ssm = ctx.client("ssm")
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    doc = ctx.unique_name("sim2real-xsvc-rb-")
    created = ssm.create_document(
        Name=doc, Content=json.dumps(_RUNBOOK), DocumentType="Automation",
        DocumentFormat="JSON", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["DocumentDescription"]
    ctx.on_cleanup(_swallow_missing(lambda: ssm.delete_document(Name=doc),
                                    "InvalidDocument"))
    version = created["DocumentVersion"]

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-rbq-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_swallow_missing(lambda: sqs.delete_queue(QueueUrl=url),
                                    "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"]

    rule = ctx.unique_name("sim2real-xsvc-rbr-")
    rule_arn = events.put_rule(
        Name=rule, State="ENABLED", Tags=[{"Key": "sim2real", "Value": CHECK}],
        EventPattern=json.dumps({"source": ["aws.ssm"],
                                 "detail-type": [_EXECUTION_TYPE, _STEP_TYPE],
                                 "detail": {"Definition": [doc]}}),
    )["RuleArn"]
    ctx.on_cleanup(_swallow_missing(lambda: events.delete_rule(Name=rule),
                                    "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    })})
    targeted = events.put_targets(Rule=rule, Targets=[{"Id": "runbook-sink", "Arn": arn}])
    ctx.on_cleanup(_swallow_missing(lambda: events.remove_targets(Rule=rule, Ids=["runbook-sink"]),
                                    "ResourceNotFoundException"))
    assert targeted["FailedEntryCount"] == 0, f"PutTargets failed: {targeted['FailedEntries']!r}"

    # A rule just created can miss events while it propagates, so the runbook is run again, a
    # bounded number of times, until one run's execution and step notifications have arrived.
    started: list[str] = []
    got: list[dict] = []
    deadline = time.monotonic() + _cap(ctx, _EVENT_WAIT_S)
    for _round in range(_RUNS):
        execution_id = ssm.start_automation_execution(DocumentName=doc)["AutomationExecutionId"]
        ctx.on_cleanup(lambda eid=execution_id: _stop_if_running(ssm, eid))
        started.append(execution_id)
        status = _finish(ctx, ssm, execution_id)
        assert status == "Success", f"the one-step runbook ended {status!r}"
        round_end = min(deadline, time.monotonic() + _ROUND_WAIT_S)
        while time.monotonic() < round_end and not _complete_runs(got):
            resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
            got.extend(json.loads(m["Body"]) for m in resp.get("Messages", []))
        if _complete_runs(got) or time.monotonic() >= deadline:
            break
    assert _complete_runs(got), (
        "no run delivered both a Success execution event and a step event; got "
        f"{sorted((e['detail-type'], e['detail'].get('Status')) for e in got)!r}"
    )

    prefix = f"arn:{partition}:ssm:{ctx.region}:{ctx.account}"
    definition_arn = f"{prefix}:automation-definition/{doc}:{version}"
    for event in got:
        kind = event["detail-type"]
        execution_id = event["detail"].get("ExecutionId")
        assert execution_id in started, f"a {kind} event for this runbook names another execution"
        assert event["source"] == "aws.ssm", f"{kind} came from {event['source']!r}"
        assert f"{prefix}:automation-execution/{execution_id}" in event["resources"], (
            f"{kind} resources lack the automation-execution ARN ({len(event['resources'])} ARNs)"
        )
        assert definition_arn in event["resources"], (
            f"{kind} resources lack the automation-definition ARN with version {version!r}"
        )
        assert event["detail"].get("Definition") == doc, f"{kind} names another runbook"
    step_events = [e for e in got if e["detail-type"] == _STEP_TYPE]
    assert {e["detail"].get("StepName") for e in step_events} == {"holdBriefly"}, (
        f"step events name steps {sorted({e['detail'].get('StepName') for e in step_events})!r}"
    )
    assert {e["detail"].get("Action") for e in step_events} == {"aws:sleep"}, (
        f"step events name actions {sorted({e['detail'].get('Action') for e in step_events})!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
