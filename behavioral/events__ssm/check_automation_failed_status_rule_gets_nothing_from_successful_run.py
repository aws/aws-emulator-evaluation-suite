"""automation-failed-status-rule-gets-nothing-from-successful-run."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automation-failed-status-rule-gets-nothing-from-successful-run"
GROUP = "automation-events"
SERVICES = ["events", "ssm"]

_DETAIL_TYPE = "EC2 Automation Execution Status-change Notification"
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


def _pattern(doc: str, status: str) -> str:
    return json.dumps({"source": ["aws.ssm"], "detail-type": [_DETAIL_TYPE],
                       "detail": {"Definition": [doc], "Status": [status]}})


def _settle(ctx, ssm, execution_id: str) -> str:
    """The final status of one execution, polled until it stops running."""
    deadline = time.monotonic() + max(20.0, min(180.0, _time_left(ctx) - 30.0))
    while True:
        got = ssm.get_automation_execution(AutomationExecutionId=execution_id)
        status = got["AutomationExecution"]["AutomationExecutionStatus"]
        if status not in ("Pending", "InProgress", "Waiting", "Cancelling"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {status!r} at the end of its wait")
        time.sleep(2)


def _ids(sqs, url: str) -> list:
    """ExecutionIds of the notifications now receivable from ``url``, each deleted once read."""
    out = []
    for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=1).get("Messages", []):
        out.append(json.loads(msg["Body"])["detail"].get("ExecutionId"))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return out


def _run_until_delivered(ctx, ssm, sqs, doc: str, url: str, runs: list) -> tuple:
    """Start runs of ``doc`` until ``url`` receives one of their notifications.

    A rule just created or updated may miss its first events, so up to four runs are tried.
    Returns (seconds from the last run's start to the arrival, the delivered run ids).
    """
    for _ in range(4):
        began = time.monotonic()
        run_id = ssm.start_automation_execution(DocumentName=doc)["AutomationExecutionId"]
        assert _UUID.match(run_id), f"the started execution id is not a UUID ({len(run_id)} chars)"
        runs.append(run_id)
        ctx.on_cleanup(lambda rid=run_id: _settle(ctx, ssm, rid))
        final = _settle(ctx, ssm, run_id)
        assert final == "Success", f"the runbook ended {final!r}, expected Success"
        until = time.monotonic() + max(10.0, min(90.0, _time_left(ctx) - 60.0))
        while time.monotonic() < until:
            delivered = sorted(set(_ids(sqs, url)) & set(runs))
            if delivered:
                return time.monotonic() - began, delivered
    raise AssertionError(f"none of {len(runs)} runs reached the queue")


def _absent_for(observe, latency_s: float, *, factor: float = 3.0, floor_s: float = 10.0) -> list:
    """Everything ``observe()`` returned over ``max(floor_s, factor * latency_s)`` seconds."""
    deadline = time.monotonic() + max(floor_s, factor * latency_s)
    seen: list = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= deadline:
            return seen
        time.sleep(1)


@tags("axis:negative-delivery", "cap:c7", "concern:eventing", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A rule matching Status Failed for a runbook gets nothing from a successful run while its
    Success twin gets the notification, and once switched to Success it receives the next run.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/monitoring-systems-manager-event-examples.html
    """
    ssm = ctx.client("ssm")
    ev = ctx.client("events")
    sqs = ctx.client("sqs")
    doc = ctx.unique_name("sim2real-xsvc-brief-")
    tag = [{"Key": "sim2real", "Value": "xsvc"}]

    ssm.create_document(Name=doc, DocumentType="Automation", DocumentFormat="JSON", Tags=tag,
                        Content=json.dumps({
                            "schemaVersion": "0.3",
                            "mainSteps": [{"name": "wait", "action": "aws:sleep",
                                           "inputs": {"Duration": "PT1S"}}],
                        }))
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=doc), "InvalidDocument"))

    wiring = {}
    for status in ("Success", "Failed"):
        url = sqs.create_queue(QueueName=ctx.unique_name(f"sim2real-xsvc-{status.lower()}-"),
                               tags={"sim2real": "xsvc"})["QueueUrl"]
        ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                                 "AWS.SimpleQueueService.NonExistentQueue"))
        arn = sqs.get_queue_attributes(
            QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
        rule = ctx.unique_name(f"sim2real-xsvc-on{status.lower()}-")
        rule_arn = ev.put_rule(Name=rule, Tags=tag, EventPattern=_pattern(doc, status))["RuleArn"]
        ctx.on_cleanup(_teardown(lambda r=rule: ev.delete_rule(Name=r), "ResourceNotFoundException"))
        sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                           "Action": "sqs:SendMessage", "Resource": arn,
                           "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}],
        })})
        put = ev.put_targets(Rule=rule, Targets=[{"Id": "q", "Arn": arn}])
        ctx.on_cleanup(_teardown(lambda r=rule: ev.remove_targets(Rule=r, Ids=["q"]),
                                 "ResourceNotFoundException"))
        assert put["FailedEntryCount"] == 0, f"target refused: {put['FailedEntries']!r}"
        wiring[status] = (rule, url)

    ok_url = wiring["Success"][1]
    fail_rule, fail_url = wiring["Failed"]
    runs: list = []
    latency, _ = _run_until_delivered(ctx, ssm, sqs, doc, ok_url, runs)

    stray = _absent_for(lambda: _ids(sqs, fail_url), latency)
    assert stray == [], f"the Failed rule received {len(stray)} notification(s) from successful runs"
    attrs = sqs.get_queue_attributes(QueueUrl=fail_url, AttributeNames=[
        "ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"])["Attributes"]
    held = int(attrs["ApproximateNumberOfMessages"]) + int(attrs["ApproximateNumberOfMessagesNotVisible"])
    assert held == 0, f"the Failed rule's queue holds {held} message(s)"

    ev.put_rule(Name=fail_rule, Tags=tag, EventPattern=_pattern(doc, "Success"))
    before = list(runs)
    _, delivered = _run_until_delivered(ctx, ssm, sqs, doc, fail_url, runs)
    early = [rid for rid in delivered if rid in before]
    assert early == [], f"the switched rule delivered {len(early)} run(s) that ended before the switch"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
