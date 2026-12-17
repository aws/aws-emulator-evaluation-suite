"""scheduled-lambda-invocation-reaches-on-success-destination."""
from __future__ import annotations

import datetime
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scheduled-lambda-invocation-reaches-on-success-destination"
GROUP = "event-propagation"
SERVICES = ["lambda", "scheduler"]

_HANDLER = """
def handler(event, context):
    return {"handled": event.get("marker"), "kind": "scheduled-echo"}
"""
_FIRE_LEAD_S = 60
_ARRIVAL_BUDGET_S = 240
_TAG = {"sim2real": "true"}


# timing:real-time — schedule: 60 s https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
@tags(
    "axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:eventing",
    "dp:api", "plane:data", "timing:real-time",
)
def run(ctx) -> None:
    """Scheduler invokes its Lambda target asynchronously: the function's OnSuccess destination
    receives a Success record of the scheduled payload, while a synchronous Invoke records nothing.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/with-eventbridge-scheduler.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-async-retain-records.html
    """
    lam = ctx.client("lambda")
    sqs = ctx.client("sqs")
    sch = ctx.client("scheduler")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    queue_name = ctx.unique_name("sim2real-xsvc-onok-")
    queue_url = sqs.create_queue(QueueName=queue_name, tags=_TAG)["QueueUrl"]
    ctx.on_cleanup(_teardown(
        lambda: sqs.delete_queue(QueueUrl=queue_url), "AWS.SimpleQueueService.NonExistentQueue"
    ))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"]
    )["Attributes"]["QueueArn"]

    fn_name = ctx.unique_name("sim2real-xsvc-echo-")
    exec_role = _role(ctx, iam, "lambda.amazonaws.com", {
        "Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn,
    })
    ctx.on_cleanup(lambda n=fn_name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    fn_arn = _create_function(ctx, lam, fn_name, exec_role)

    _put_destination(lam, fn_name, queue_arn)
    cfg = lam.get_function_event_invoke_config(FunctionName=fn_name)
    assert cfg["DestinationConfig"]["OnSuccess"]["Destination"] == queue_arn, (
        f"OnSuccess destination reads back as {cfg['DestinationConfig']!r}"
    )

    sync_marker = ctx.unique_name("sync-")
    sync = lam.invoke(
        FunctionName=fn_name, InvocationType="RequestResponse",
        Payload=json.dumps({"marker": sync_marker}).encode(),
    )
    sync_body = json.loads(sync["Payload"].read())
    assert sync["StatusCode"] == 200 and sync_body == {
        "handled": sync_marker, "kind": "scheduled-echo"
    }, f"synchronous Invoke answered {sync['StatusCode']!r} with {sync_body!r}"

    sched_role = _role(ctx, iam, "scheduler.amazonaws.com", {
        "Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn,
    })
    marker = ctx.unique_name("sched-")
    payload = {"marker": marker, "origin": "schedule"}
    due = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=_FIRE_LEAD_S)
    schedule = ctx.unique_name("sim2real-xsvc-async-")
    _create_schedule(sch, schedule, {
        "ScheduleExpression": f"at({due.strftime('%Y-%m-%dT%H:%M:%S')})",
        "ScheduleExpressionTimezone": "UTC",
        "FlexibleTimeWindow": {"Mode": "OFF"},
        "Target": {
            "Arn": fn_arn, "RoleArn": sched_role, "Input": json.dumps(payload),
            "RetryPolicy": {"MaximumRetryAttempts": 0, "MaximumEventAgeInSeconds": 60},
        },
    })
    ctx.on_cleanup(_teardown(
        lambda: sch.delete_schedule(Name=schedule), "ResourceNotFoundException"
    ))

    records = _collect_until(ctx, sqs, queue_url, marker)
    ours = [r for r in records if r.get("requestPayload", {}).get("marker") == marker]
    stray = [r for r in records if r.get("requestPayload", {}).get("marker") == sync_marker]
    assert len(ours) == 1, f"expected one destination record of the schedule, got {ours!r}"
    record = ours[0]
    rc = record.get("requestContext", {})
    assert record.get("version") == "1.0", f"record version is {record.get('version')!r}"
    assert rc.get("condition") == "Success", f"record condition is {rc.get('condition')!r}"
    assert rc.get("approximateInvokeCount") == 1, (
        f"approximateInvokeCount is {rc.get('approximateInvokeCount')!r}, expected 1"
    )
    assert rc.get("functionArn") == f"{fn_arn}:$LATEST", (
        f"record functionArn {rc.get('functionArn')!r} is not this function's $LATEST"
    )
    assert record.get("requestPayload") == payload, (
        f"requestPayload {record.get('requestPayload')!r} differs from the schedule Input {payload!r}"
    )
    assert record.get("responseContext", {}).get("statusCode") == 200, (
        f"responseContext is {record.get('responseContext')!r}"
    )
    assert record.get("responsePayload") == {"handled": marker, "kind": "scheduled-echo"}, (
        f"responsePayload is {record.get('responsePayload')!r}"
    )
    assert stray == [], f"the synchronous Invoke produced destination records: {stray!r}"


def _teardown(undo, *not_found: str):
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _role(ctx, iam, principal: str, statement: dict) -> str:
    """A role ``principal`` may assume, carrying one inline statement; deleted at cleanup."""
    name = ctx.unique_name("sim2real-xsvc-r-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "true"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda n=name: _delete_role(iam, n))
    iam.put_role_policy(RoleName=name, PolicyName="only", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [statement]}
    ))
    return arn


def _delete_role(iam, name: str) -> None:
    try:
        iam.delete_role_policy(RoleName=name, PolicyName="only")
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _create_function(ctx, lam, name: str, role_arn: str) -> str:
    """Create the function, waiting out the new role's propagation, then wait until Active."""
    code = _zip()
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="index.handler", Code={"ZipFile": code}, Timeout=10, Tags=_TAG,
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(
        lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException"
    ))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return arn


def _put_destination(lam, name: str, queue_arn: str) -> None:
    """Set the OnSuccess destination, waiting out the execution role's propagation."""
    for attempt in range(10):
        try:
            lam.put_function_event_invoke_config(
                FunctionName=name, MaximumRetryAttempts=0,
                DestinationConfig={"OnSuccess": {"Destination": queue_arn}},
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


def _create_schedule(sch, name: str, spec: dict) -> None:
    """CreateSchedule, retried only while Scheduler cannot yet assume the new role."""
    for attempt in range(10):
        try:
            sch.create_schedule(Name=name, **spec)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "ValidationException"
                    or "assume" not in err.get("Message", "").lower() or attempt == 9):
                raise
            time.sleep(min(2 ** attempt, 10))


def _collect_until(ctx, sqs, url: str, marker: str) -> list:
    """Every destination record read until the schedule's own record has arrived."""
    left = ctx.time_left()
    budget = _ARRIVAL_BUDGET_S if left is None else min(_ARRIVAL_BUDGET_S, max(left - 60, 30))
    deadline = time.monotonic() + budget
    seen: list = []
    while True:
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
        for msg in got.get("Messages", []):
            seen.append(json.loads(msg["Body"]))
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        if any(r.get("requestPayload", {}).get("marker") == marker for r in seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(
                f"no OnSuccess record of the scheduled invocation within {budget:.0f}s; "
                f"records seen: {seen!r}"
            )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
