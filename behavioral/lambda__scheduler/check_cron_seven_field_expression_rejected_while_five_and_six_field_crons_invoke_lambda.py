"""cron-seven-field-expression-rejected-while-five-and-six-field-crons-invoke-lambda."""
from __future__ import annotations

import datetime
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cron-seven-field-expression-rejected-while-five-and-six-field-crons-invoke-lambda"
GROUP = "schedule-expression"
SERVICES = ["lambda", "scheduler"]

_HANDLER = """
import json
import os

import boto3

_out = boto3.client("sqs")


def handler(event, context):
    _out.send_message(QueueUrl=os.environ["OUT_URL"], MessageBody=json.dumps(event))
    return "ok"
"""
_LEAD_S = 75
_ARRIVAL_SLACK_S = 180
_HOLD_S = 45
_TAG = {"sim2real": "true"}


# timing:real-time — schedule: 75 s https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
@tags(
    "axis:rejection", "cap:c3", "cap:c4", "concern:negative-classes", "concern:eventing",
    "concern:data-plane", "dp:api", "plane:data", "plane:control", "timing:real-time",
)
def run(ctx) -> None:
    """A Scheduler cron takes five fields or six with a Year: both forms invoke the Lambda target
    once at the same minute, while a seven-field form with a leading seconds field is refused.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
    """
    lam = ctx.client("lambda")
    sqs = ctx.client("sqs")
    sch = ctx.client("scheduler")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    out_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-cronout-"), tags=_TAG)[
        "QueueUrl"
    ]
    ctx.on_cleanup(_teardown(
        lambda: sqs.delete_queue(QueueUrl=out_url), "AWS.SimpleQueueService.NonExistentQueue"
    ))
    out_arn = sqs.get_queue_attributes(
        QueueUrl=out_url, AttributeNames=["QueueArn"]
    )["Attributes"]["QueueArn"]

    fn_name = ctx.unique_name("sim2real-xsvc-cronfn-")
    exec_role = _role(ctx, iam, "lambda.amazonaws.com", {
        "Effect": "Allow", "Action": "sqs:SendMessage", "Resource": out_arn,
    })
    ctx.on_cleanup(lambda n=fn_name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    fn_arn = _create_function(ctx, lam, fn_name, exec_role, out_url)
    sched_role = _role(ctx, iam, "scheduler.amazonaws.com", {
        "Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn,
    })

    now = datetime.datetime.now(datetime.timezone.utc)
    fire = (now + datetime.timedelta(seconds=_LEAD_S + 59)).replace(second=0, microsecond=0)
    fields = f"{fire.minute} {fire.hour} {fire.day} {fire.month} ?"
    forms = {
        "five": f"cron({fields})",
        "six": f"cron({fields} {fire.year})",
    }
    seven = f"cron(0 {fields} {fire.year})"

    def spec(expression: str, marker: str) -> dict:
        return {
            "ScheduleExpression": expression,
            "ScheduleExpressionTimezone": "UTC",
            "FlexibleTimeWindow": {"Mode": "OFF"},
            "Target": {
                "Arn": fn_arn, "RoleArn": sched_role,
                "Input": json.dumps({"marker": marker, "at": "<aws.scheduler.scheduled-time>"}),
            },
        }

    markers = {}
    for form, expression in forms.items():
        name = ctx.unique_name(f"sim2real-xsvc-cron{form}-")
        markers[form] = ctx.unique_name(f"{form}-")
        ctx.on_cleanup(_teardown(
            lambda n=name: sch.delete_schedule(Name=n), "ResourceNotFoundException"
        ))
        _create_schedule(sch, name, spec(expression, markers[form]))
        echoed = sch.get_schedule(Name=name)["ScheduleExpression"]
        assert echoed == expression, (
            f"GetSchedule of the {form}-field cron echoes {echoed!r}, expected {expression!r}"
        )

    bad = ctx.unique_name("sim2real-xsvc-cronseven-")
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=bad), "ResourceNotFoundException"))
    refused = _refusal(lambda: sch.create_schedule(Name=bad, **spec(seven, "seven")))
    assert refused == ("ValidationException", f"Invalid Schedule Expression {seven}."), (
        f"CreateSchedule with the seven-field {seven!r} answered {refused!r}"
    )
    missing = _refusal(lambda: sch.get_schedule(Name=bad))
    assert missing == ("ResourceNotFoundException", f"Schedule {bad} does not exist."), (
        f"GetSchedule of the refused schedule answered {missing!r}"
    )

    events = _await_events(ctx, sqs, out_url, set(markers.values()), fire)
    expected_at = fire.strftime("%Y-%m-%dT%H:%M:%SZ")
    for form, marker in markers.items():
        got = [e for e in events if e.get("marker") == marker]
        assert got == [{"marker": marker, "at": expected_at}], (
            f"the {form}-field cron delivered {got!r}, expected one event at {expected_at!r}"
        )
    stray = [e for e in events if e.get("marker") not in markers.values()]
    assert stray == [], f"the function received events no schedule here sent: {stray!r}"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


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
                    budget_s: float = 90.0) -> None:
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
    """A role ``principal`` may assume with exactly one inline statement; deleted at cleanup."""
    name = ctx.unique_name("sim2real-xsvc-cr-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "true"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda n=name: _delete_role(iam, n))
    iam.put_role_policy(RoleName=name, PolicyName="one", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [statement]}
    ))
    return arn


def _delete_role(iam, name: str) -> None:
    try:
        iam.delete_role_policy(RoleName=name, PolicyName="one")
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _create_function(ctx, lam, name: str, role_arn: str, out_url: str) -> str:
    """Create the forwarding function once its role is assumable, then wait until Active."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": buf.getvalue()}, Timeout=15, Tags=_TAG,
                Environment={"Variables": {"OUT_URL": out_url}},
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


def _await_events(ctx, sqs, url: str, wanted: set, fire: datetime.datetime) -> list:
    """Every event the function forwarded: polled until each ``wanted`` marker has arrived, then
    for a bounded hold so that a second delivery of any marker is seen too."""
    until = (fire - datetime.datetime.now(datetime.timezone.utc)).total_seconds() + _ARRIVAL_SLACK_S
    left = ctx.time_left()
    if left is not None:
        until = min(until, max(left - 60, 30))
    deadline = time.monotonic() + until
    seen: list = []
    hold_until = None
    while True:
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
        for msg in got.get("Messages", []):
            seen.append(json.loads(msg["Body"]))
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        if hold_until is None and wanted <= {e.get("marker") for e in seen}:
            hold_until = time.monotonic() + _HOLD_S
        if hold_until is not None:
            if time.monotonic() >= hold_until:
                return seen
            continue
        if time.monotonic() > deadline:
            raise AssertionError(
                f"not every cron form invoked the function within {until:.0f}s; events: {seen!r}"
            )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
