"""maintenance-window-automation-task-invocation-events-report-complete."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "maintenance-window-automation-task-invocation-events-report-complete"
GROUP = "maintenance-window-events"
SERVICES = ["events", "ssm"]

_KIND = "Maintenance Window Task Target Invocation State-change Notification"
_MARK = "maintenance-window-automation-events"
_WINDOW_ENDED = {"SUCCESS", "FAILED", "TIMED_OUT", "CANCELLED", "SKIPPED_OVERLAPPING"}


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; any error but the resource's own not-found codes is raised."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, keep: float) -> float:
    """How long a wait may run: the runner's remaining time less ``keep``, at least 30 s."""
    left = ctx.time_left()
    return max(30.0, (left if left is not None else 600.0) - keep)


def _notifications(sqs, url: str, window_id: str) -> list:
    """Task-target-invocation events for ``window_id`` taken off the queue."""
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1).get(
        "Messages", [])
    out = []
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        body = json.loads(m["Body"])
        if body.get("detail-type") == _KIND and window_id in json.dumps(body.get("detail", {})):
            out.append(body["detail"])
    return out


# timing:real-time — schedule: 120 s https://docs.aws.amazon.com/systems-manager/latest/userguide/reference-cron-and-rate-expressions.html
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:eventing", "plane:data", "dp:api",
      "timing:real-time")
def run(ctx) -> None:
    """For a maintenance window Automation task, invocation events report IN_PROGRESS and
    COMPLETE for the task, never SUCCESS, while the task invocation itself reads SUCCESS.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/reference-eventbridge-events.html
    """
    events, ssm = ctx.client("events"), ctx.client("ssm")
    iam, sqs = ctx.client("iam"), ctx.client("sqs")

    role = ctx.unique_name("sim2real-xsvc-mwrole-")
    doc = ctx.unique_name("sim2real-xsvc-mwdoc-")
    rule = ctx.unique_name("sim2real-xsvc-mwrule-")
    queue = ctx.unique_name("sim2real-xsvc-mwq-")
    window = ctx.unique_name("sim2real-xsvc-mw-")

    role_arn = iam.create_role(
        RoleName=role, Tags=[{"Key": "sim2real", "Value": _MARK}],
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                           "Principal": {"Service": "ssm.amazonaws.com"}}],
        }),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    arn = f"arn:aws:ssm:{ctx.region}:{ctx.account}"
    iam.put_role_policy(RoleName=role, PolicyName="window-task", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "ssm:StartAutomationExecution",
             "Resource": [f"{arn}:automation-definition/{doc}:*", f"{arn}:document/{doc}",
                          f"{arn}:automation-execution/*"]},
            {"Effect": "Allow", "Action": ["ssm:GetAutomationExecution"],
             "Resource": f"{arn}:automation-execution/*"},
            {"Effect": "Allow", "Action": "iam:PassRole", "Resource": role_arn},
        ],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="window-task"), "NoSuchEntity"
    ))

    ssm.create_document(
        Name=doc, DocumentType="Automation", DocumentFormat="JSON",
        Tags=[{"Key": "sim2real", "Value": _MARK}],
        Content=json.dumps({
            "schemaVersion": "0.3", "description": "Waits one second.",
            "mainSteps": [{"name": "rest", "action": "aws:sleep", "inputs": {"Duration": "PT1S"}}],
        }),
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=doc), "InvalidDocument"))

    url = sqs.create_queue(QueueName=queue, tags={"sim2real": _MARK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"]
    rule_arn = events.put_rule(
        Name=rule, Tags=[{"Key": "sim2real", "Value": _MARK}],
        EventPattern=json.dumps({"source": ["aws.ssm"], "detail-type": [_KIND]}),
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Principal": {"Service": "events.amazonaws.com"},
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}],
    })})
    put = events.put_targets(Rule=rule, Targets=[{"Id": "inbox", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, Ids=["inbox"]),
                             "ResourceNotFoundException"))
    assert put["FailedEntryCount"] == 0, f"PutTargets refused the queue target: {put!r}"

    # A one-time window two minutes ahead of the live clock.
    start = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=120)
    window_id = ssm.create_maintenance_window(
        Name=window, Schedule=f"at({start:%Y-%m-%dT%H:%M:%S})", ScheduleTimezone="UTC",
        Duration=1, Cutoff=0, AllowUnassociatedTargets=True,
        Tags=[{"Key": "sim2real", "Value": _MARK}],
    )["WindowId"]
    ctx.on_cleanup(_teardown(lambda: ssm.delete_maintenance_window(WindowId=window_id),
                             "DoesNotExistException"))
    ssm.register_task_with_maintenance_window(
        WindowId=window_id, TaskArn=doc, TaskType="AUTOMATION", ServiceRoleArn=role_arn,
        Priority=1, Name="rest",
        TaskInvocationParameters={"Automation": {"DocumentVersion": "$DEFAULT"}},
    )

    deadline = time.monotonic() + _budget(ctx, 150.0)
    seen: list = []
    runs: list = []
    while True:
        runs = ssm.describe_maintenance_window_executions(WindowId=window_id)["WindowExecutions"]
        seen += _notifications(sqs, url, window_id)
        if runs and runs[0]["Status"] in _WINDOW_ENDED:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the window never finished a run; executions: {runs!r}")
        time.sleep(2)
    assert [r["Status"] for r in runs] == ["SUCCESS"], f"the window's runs ended {runs!r}"

    run_id = runs[0]["WindowExecutionId"]
    tasks = ssm.describe_maintenance_window_execution_tasks(WindowExecutionId=run_id)[
        "WindowExecutionTaskIdentities"]
    assert [t["Status"] for t in tasks] == ["SUCCESS"], f"the window's task ran as {tasks!r}"
    calls = ssm.describe_maintenance_window_execution_task_invocations(
        WindowExecutionId=run_id, TaskId=tasks[0]["TaskExecutionId"]
    )["WindowExecutionTaskInvocationIdentities"]
    assert [(c["TaskType"], c["Status"]) for c in calls] == [("AUTOMATION", "SUCCESS")], (
        f"the task invocation reads {calls!r}, expected one successful Automation invocation"
    )
    automation = ssm.get_automation_execution(AutomationExecutionId=calls[0]["ExecutionId"])[
        "AutomationExecution"]
    assert automation["AutomationExecutionStatus"] == "Success", (
        f"the Automation run behind the task ended {automation['AutomationExecutionStatus']!r}"
    )

    # Drain past the first COMPLETE until the queue stays empty for a while, so a later event
    # with another status is still read.
    deadline = time.monotonic() + _budget(ctx, 60.0)
    last_arrival = time.monotonic()
    while True:
        fresh = _notifications(sqs, url, window_id)
        now = time.monotonic()
        if fresh:
            seen += fresh
            last_arrival = now
        complete = any(d.get("status") == "COMPLETE" for d in seen)
        if complete and (now - last_arrival >= 20.0 or now > deadline):
            break
        if now > deadline:
            raise AssertionError(f"no COMPLETE invocation event arrived; events seen: {seen!r}")
        time.sleep(1)
    statuses = {d.get("status") for d in seen}
    assert statuses <= {"IN_PROGRESS", "COMPLETE"}, (
        f"Automation task invocation events carried statuses {sorted(map(str, statuses))!r}; "
        f"only IN_PROGRESS and COMPLETE are reported for this task type"
    )
    task = (run_id, tasks[0]["TaskExecutionId"])
    for status in ("IN_PROGRESS", "COMPLETE"):
        named = {(d.get("window-execution-id"), d.get("task-execution-id"))
                 for d in seen if d.get("status") == status}
        assert named == {task}, (
            f"{status} events name window runs and tasks {sorted(map(str, named))!r}, "
            f"expected only the window run and task the API reports"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
