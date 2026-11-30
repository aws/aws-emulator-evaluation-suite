"""automation-status-change-events-reach-rule-queue."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automation-status-change-events-reach-rule-queue"
GROUP = "automation-events"
SERVICES = ["events", "ssm"]

_EXECUTION_TYPE = "EC2 Automation Execution Status-change Notification"
_STEP_TYPE = "EC2 Automation Step Status-change Notification"
_STEP = "holdBriefly"
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _time_left(ctx, default: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default`` outside a runner's budget."""
    left = ctx.time_left()
    return default if left is None else left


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


def _await_finished(ctx, ssm, execution_id: str) -> str:
    """Poll one execution until it leaves its running states; return its final status."""
    deadline = time.monotonic() + max(20.0, min(180.0, _time_left(ctx) - 30.0))
    while True:
        status = ssm.get_automation_execution(
            AutomationExecutionId=execution_id)["AutomationExecution"]["AutomationExecutionStatus"]
        if status not in ("Pending", "InProgress", "Waiting", "Cancelling"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {status!r} when the wait ran out")
        time.sleep(2)


def _drain(sqs, url: str) -> list:
    """Every event body currently receivable from ``url``, deleted as read."""
    bodies = []
    for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=1).get("Messages", []):
        bodies.append(json.loads(msg["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return bodies


@tags("axis:happy-path", "cap:c7", "concern:eventing", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A rule on the default bus matching aws.ssm Automation status changes for one runbook receives
    the execution's Success notification and its step's Success notification, both naming the run.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/monitoring-systems-manager-event-examples.html
    """
    ssm = ctx.client("ssm")
    ev = ctx.client("events")
    sqs = ctx.client("sqs")
    doc = ctx.unique_name("sim2real-xsvc-pause-")
    rule = ctx.unique_name("sim2real-xsvc-autoevt-")
    tag = [{"Key": "sim2real", "Value": "xsvc"}]

    ssm.create_document(Name=doc, DocumentType="Automation", DocumentFormat="JSON", Tags=tag,
                        Content=json.dumps({
                            "schemaVersion": "0.3",
                            "mainSteps": [{"name": _STEP, "action": "aws:sleep",
                                           "inputs": {"Duration": "PT2S"}}],
                        }))
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=doc), "InvalidDocument"))

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-autoq-"),
                           tags={"sim2real": "xsvc"})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    rule_arn = ev.put_rule(Name=rule, Tags=tag, EventPattern=json.dumps({
        "source": ["aws.ssm"],
        "detail-type": [_EXECUTION_TYPE, _STEP_TYPE],
        "detail": {"Definition": [doc]},
    }))["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: ev.delete_rule(Name=rule), "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}],
    })})
    put = ev.put_targets(Rule=rule, Targets=[{"Id": "queue", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(lambda: ev.remove_targets(Rule=rule, Ids=["queue"]),
                             "ResourceNotFoundException"))
    assert put["FailedEntryCount"] == 0, f"the queue target was refused: {put['FailedEntries']!r}"

    # A new rule can miss events emitted in its first moments, so a run whose notifications
    # never arrive is followed by another run of the same runbook.
    seen: list = []
    started: list = []
    hit = None
    deadline = time.monotonic() + max(60.0, _time_left(ctx) - 60.0)
    while hit is None:
        if len(started) >= 4:
            raise AssertionError(f"none of {len(started)} runs produced a Success notification")
        run_id = ssm.start_automation_execution(DocumentName=doc)["AutomationExecutionId"]
        assert _UUID.match(run_id), f"the started execution id is not a UUID ({len(run_id)} chars)"
        started.append(run_id)
        ctx.on_cleanup(lambda rid=run_id: _await_finished(ctx, ssm, rid))
        final = _await_finished(ctx, ssm, run_id)
        assert final == "Success", f"the runbook ended {final!r}, expected Success"
        window_end = time.monotonic() + 90
        while hit is None and time.monotonic() < window_end:
            seen += _drain(sqs, url)
            for rid in started:
                kinds = {(e["detail-type"], e["detail"].get("Status")) for e in seen
                         if e["detail"].get("ExecutionId") == rid}
                if {(_EXECUTION_TYPE, "Success"), (_STEP_TYPE, "Success")} <= kinds:
                    hit = rid
            if time.monotonic() > deadline:
                raise AssertionError(f"no Success notification pair arrived; saw {len(seen)} event(s)")

    mine = [e for e in seen if e["detail"].get("ExecutionId") == hit]
    execution = next(e for e in mine
                     if e["detail-type"] == _EXECUTION_TYPE and e["detail"]["Status"] == "Success")
    step = next(e for e in mine
                if e["detail-type"] == _STEP_TYPE and e["detail"]["Status"] == "Success")
    for event in (execution, step):
        assert event["source"] == "aws.ssm", f"source was {event['source']!r}"
        assert event["account"] == ctx.account, "the notification names another account"
        assert event["region"] == ctx.region, f"region was {event['region']!r}"
        assert event["detail"]["Definition"] == doc, (
            f"Definition was {event['detail']['Definition']!r}, expected the runbook's name")
        assert any(r.endswith(f":automation-execution/{hit}") for r in event["resources"]), (
            f"resources {len(event['resources'])} entries, none the execution's ARN")
    assert step["detail"]["StepName"] == _STEP, f"StepName was {step['detail']['StepName']!r}"
    assert step["detail"]["Action"] == "aws:sleep", f"Action was {step['detail']['Action']!r}"
    strays = {e["detail"].get("Definition") for e in seen} - {doc}
    assert not strays, f"the rule delivered notifications for {len(strays)} other runbook(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
