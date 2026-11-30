"""maintenance-window-task-execution-emits-state-change-events."""
from __future__ import annotations

import datetime
import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "maintenance-window-task-execution-emits-state-change-events"
GROUP = "maintenance-window-events"
SERVICES = ["events", "ssm"]

_DETAIL_TYPE = "Maintenance Window Task Execution State-change Notification"
_TASK_STATES = {"CANCELLED", "CANCELLING", "FAILED", "IN_PROGRESS", "SUCCESS", "TIMED_OUT"}
_WINDOW_DONE = {"SUCCESS", "FAILED", "TIMED_OUT", "CANCELLED", "SKIPPED_OVERLAPPING"}
_HANDLER = "def handler(event, context):\n    return {'seen': event.get('token')}\n"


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _wait_s(ctx, cap: float, reserve: float = 60.0, floor: float = 30.0) -> float:
    """A wait bounded by the check's remaining budget, never below ``floor``."""
    left = ctx.time_left()
    if left is None:
        return cap
    return max(floor, min(cap, left - reserve))


def _role(ctx, iam, prefix: str, service: str, tag: list) -> tuple[str, str]:
    name = ctx.unique_name(prefix)
    arn = iam.create_role(
        RoleName=name, Tags=tag,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                           "Action": "sts:AssumeRole"}],
        }),
    )["Role"]["Arn"]
    return name, arn


def _delete_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _create_function(ctx, lam, name: str, role_arn: str, tag: dict) -> str:
    """Create the function, retrying while its new role is not yet assumable."""
    deadline = time.monotonic() + _wait_s(ctx, 90.0)
    delay = 2.0
    for _ in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="index.handler",
                Role=role_arn, Code={"ZipFile": _zip()}, Timeout=10, Tags=tag,
            )["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException":
                raise
            if time.monotonic() + delay > deadline:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 15.0)
    raise AssertionError("the function's role never became assumable")


def _instant(detail: dict, key: str) -> datetime.datetime:
    """The ISO-8601 timestamp ``detail[key]``, as an aware datetime; a missing or bad one raises."""
    raw = detail.get(key)
    assert isinstance(raw, str), f"the event detail has no {key} string: keys {sorted(detail)!r}"
    try:
        parsed = datetime.datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError as exc:
        raise AssertionError(f"the event's {key} {raw!r} is not an ISO-8601 timestamp") from exc
    assert parsed.tzinfo is not None, f"the event's {key} {raw!r} carries no UTC offset"
    return parsed


def _window_execution(ssm, window_id: str) -> dict | None:
    """The window's finished execution, if it has one."""
    runs = ssm.describe_maintenance_window_executions(WindowId=window_id)["WindowExecutions"]
    done = [r for r in runs if r.get("Status") in _WINDOW_DONE]
    return done[0] if done else None


# timing:real-time — schedule: 120 s https://docs.aws.amazon.com/systems-manager/latest/userguide/reference-cron-and-rate-expressions.html
@tags("axis:happy-path", "cap:c4", "concern:eventing", "concern:data-plane", "dp:api", "plane:data",
      "timing:real-time")
def run(ctx) -> None:
    """When a maintenance window runs a task, Systems Manager emits Task Execution State-change
    events to the default bus naming the window and the task execution, among them a SUCCESS event
    whose end-time is not earlier than its start-time.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/reference-eventbridge-events.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/maintenance-windows-targetless-tasks.html
    """
    ssm = ctx.client("ssm")
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    # The function's role carries no permissions, so the function writes no logs of its own.
    fn_role, fn_role_arn = _role(ctx, iam, "sim2real-xsvc-mwfn-", "lambda.amazonaws.com", tag)
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, fn_role), "NoSuchEntity"))
    fn = ctx.unique_name("sim2real-xsvc-mwtask-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = _create_function(ctx, lam, fn, fn_role_arn, {"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 45}
    )

    mw_role, mw_role_arn = _role(ctx, iam, "sim2real-xsvc-mwsvc-", "ssm.amazonaws.com", tag)
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, mw_role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=mw_role, PolicyName="invoke-task",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "lambda:InvokeFunction",
                           "Resource": [fn_arn, f"{fn_arn}:*"]}],
        }),
    )

    queue_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-mwevents-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(
        lambda: sqs.delete_queue(QueueUrl=queue_url), "AWS.SimpleQueueService.NonExistentQueue"
    ))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"]
    )["Attributes"]["QueueArn"]

    # A one-time window a couple of minutes out leaves time to wire the rule before it runs.
    start = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=150)
    start = start.replace(second=0, microsecond=0) + datetime.timedelta(minutes=1)
    window_id = ssm.create_maintenance_window(
        Name=ctx.unique_name("sim2real-xsvc-mw-"),
        Schedule=f"at({start.strftime('%Y-%m-%dT%H:%M:%S')})",
        Duration=1, Cutoff=0, AllowUnassociatedTargets=False, Tags=tag,
    )["WindowId"]
    ctx.on_cleanup(_teardown(
        lambda: ssm.delete_maintenance_window(WindowId=window_id), "DoesNotExistException"
    ))
    window_arn = f"arn:aws:ssm:{ctx.region}:{ctx.account}:maintenancewindow/{window_id}"

    rule = ctx.unique_name("sim2real-xsvc-mwrule-")
    rule_arn = events.put_rule(
        Name=rule, Tags=tag,
        EventPattern=json.dumps({
            "source": ["aws.ssm"], "detail-type": [_DETAIL_TYPE],
            "detail": {"window-id": [window_id]},
        }),
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}],
    })})
    put = events.put_targets(Rule=rule, Targets=[{"Id": "queue", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(
        lambda: events.remove_targets(Rule=rule, Ids=["queue"]), "ResourceNotFoundException"
    ))
    assert put["FailedEntryCount"] == 0, f"PutTargets refused the queue: {put['FailedEntries']!r}"

    token = uuid.uuid4().hex
    ssm.register_task_with_maintenance_window(
        WindowId=window_id, TaskArn=fn_arn, TaskType="LAMBDA", ServiceRoleArn=mw_role_arn,
        Priority=1, Name="invoke-once",
        TaskInvocationParameters={"Lambda": {"Payload": json.dumps({"token": token}).encode()}},
    )

    deadline = time.monotonic() + _wait_s(ctx, 600.0)
    run_ = None
    while run_ is None:
        run_ = _window_execution(ssm, window_id)
        if run_ is None:
            if time.monotonic() > deadline:
                raise AssertionError("the one-time maintenance window never finished an execution")
            time.sleep(2)
    assert run_["Status"] == "SUCCESS", f"the window execution ended {run_['Status']!r}, not 'SUCCESS'"
    execution_id = run_["WindowExecutionId"]
    tasks = ssm.describe_maintenance_window_execution_tasks(
        WindowExecutionId=execution_id
    )["WindowExecutionTaskIdentities"]
    assert len(tasks) == 1, f"the window ran {len(tasks)} task execution(s), expected the one task"
    task = tasks[0]
    assert task["Status"] == "SUCCESS", f"the task execution ended {task['Status']!r}, not 'SUCCESS'"
    assert task["TaskType"] == "LAMBDA", f"the task ran as {task['TaskType']!r}, not 'LAMBDA'"

    seen: list[dict] = []
    deadline = time.monotonic() + _wait_s(ctx, 180.0)
    while not any(e["detail"].get("status") == "SUCCESS" for e in seen):
        for msg in sqs.receive_message(
            QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=5
        ).get("Messages", []):
            seen.append(json.loads(msg["Body"]))
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
        if time.monotonic() > deadline:
            raise AssertionError(
                f"no SUCCESS task execution event arrived; statuses seen "
                f"{[e['detail'].get('status') for e in seen]!r}"
            )

    for event in seen:
        assert event["source"] == "aws.ssm", f"event source was {event['source']!r}"
        assert event["detail-type"] == _DETAIL_TYPE, f"detail-type was {event['detail-type']!r}"
        assert event["account"] == ctx.account and event["region"] == ctx.region, (
            f"the event named another account or region ({event['region']!r})"
        )
        assert window_arn in event["resources"], (
            f"the event's resources {len(event['resources'])} entr(ies) omit the window's ARN"
        )
        detail = event["detail"]
        assert detail.get("status") in _TASK_STATES, (
            f"status {detail.get('status')!r} is not a documented task execution state"
        )
        assert detail.get("window-id") == window_id, "the event named another window"
        assert detail.get("window-execution-id") == execution_id, (
            "the event's window-execution-id is not the execution Systems Manager reports"
        )
        assert detail.get("task-execution-id") == task["TaskExecutionId"], (
            "the event's task-execution-id is not the task execution Systems Manager reports"
        )
    for event in (e for e in seen if e["detail"]["status"] == "SUCCESS"):
        began = _instant(event["detail"], "start-time")
        ended = _instant(event["detail"], "end-time")
        assert ended >= began, (
            f"the SUCCESS event's end-time {ended.isoformat()} precedes its start-time "
            f"{began.isoformat()}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
