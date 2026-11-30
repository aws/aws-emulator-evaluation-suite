"""lambda-target-non-json-input-rejected-while-sqs-target-delivers-it."""
from __future__ import annotations

import datetime
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-target-non-json-input-rejected-while-sqs-target-delivers-it"
GROUP = "scheduler-input-rejected"
SERVICES = ["lambda", "scheduler", "sqs"]

_LABEL = {"sim2real": "scheduler-input-format"}
_TEXT = "order 42 shipped; not { json"

_NOOP = '''
def handler(event, context):
    return {"ok": True}
'''


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 4.0,
                    budget_s: float = 120.0) -> None:
    """Delete ``name`` until ``reads`` consecutive reads find it absent; raise past the budget."""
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _rejection(fn) -> tuple[str, str]:
    """``(code, message)`` that ``fn`` is refused with; an acceptance raises with the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected CreateSchedule to be refused, it returned {result!r}")


def _make_role(ctx, iam, name: str, principal: str, statement: dict) -> str:
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": k, "Value": v} for k, v in _LABEL.items()])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if statement:
        iam.put_role_policy(RoleName=name, PolicyName="scoped", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": [statement]}))
        ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name,
                                                                PolicyName="scoped"),
                                 "NoSuchEntity"))
    return arn


def _at(seconds: int) -> str:
    """``at()`` for the first whole UTC second at least ``seconds`` away."""
    when = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=seconds)
    when = when.replace(microsecond=0) + datetime.timedelta(seconds=1)
    return f"at({when.strftime('%Y-%m-%dT%H:%M:%S')})"


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:eventing", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateSchedule refuses plain-text Input for a Lambda target, which needs well-formed JSON,
    and stores no schedule; the same text is accepted for an SQS target and arrives as the
    message body verbatim, and JSON Input makes the identical Lambda schedule acceptable.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    sched = ctx.client("scheduler")
    sqs = ctx.client("sqs")

    qname = ctx.unique_name("sim2real-xsvc-schin-")
    qurl = sqs.create_queue(QueueName=qname, tags=_LABEL)["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=qurl),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    qarn = sqs.get_queue_attributes(QueueUrl=qurl, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"]

    fname = ctx.unique_name("sim2real-xsvc-schinfn-")
    farn_form = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fname}"
    fn_role = _make_role(ctx, iam, ctx.unique_name("sim2real-xsvc-schinfn-r-"),
                         "lambda.amazonaws.com", {})
    to_lambda = _make_role(ctx, iam, ctx.unique_name("sim2real-xsvc-schin-l-"),
                           "scheduler.amazonaws.com",
                           {"Effect": "Allow", "Action": "lambda:InvokeFunction",
                            "Resource": farn_form})
    to_queue = _make_role(ctx, iam, ctx.unique_name("sim2real-xsvc-schin-q-"),
                          "scheduler.amazonaws.com",
                          {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": qarn})

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("noop.py", _NOOP)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fname}"))
    for attempt in range(10):
        try:
            farn = lam.create_function(
                FunctionName=fname, Runtime="python3.13", Role=fn_role, Handler="noop.handler",
                Code={"ZipFile": archive.getvalue()}, Tags=_LABEL)["FunctionArn"]
            break
        except ClientError as exc:
            # Lambda refuses a role it cannot assume yet; IAM propagation settles within seconds.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fname),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fname,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    group = ctx.unique_name("sim2real-xsvc-schin-g-")
    sched.create_schedule_group(Name=group, Tags=[{"Key": k, "Value": v}
                                                  for k, v in _LABEL.items()])
    ctx.on_cleanup(_teardown(lambda: sched.delete_schedule_group(Name=group),
                             "ResourceNotFoundException"))

    def schedule(name: str, target: dict, expression: str) -> dict:
        return sched.create_schedule(
            Name=name, GroupName=group, ScheduleExpression=expression,
            ScheduleExpressionTimezone="UTC", FlexibleTimeWindow={"Mode": "OFF"},
            Target=target, State="ENABLED", ActionAfterCompletion="NONE")

    queue_name = ctx.unique_name("sim2real-xsvc-schin-qs-")
    schedule(queue_name, {"Arn": qarn, "RoleArn": to_queue, "Input": _TEXT}, _at(15))
    ctx.on_cleanup(_teardown(lambda: sched.delete_schedule(Name=queue_name, GroupName=group),
                             "ResourceNotFoundException"))

    # A week out: the Lambda schedules never fire while the check runs.
    later = _at(7 * 24 * 3600)
    lambda_name = ctx.unique_name("sim2real-xsvc-schin-ls-")
    got = _rejection(lambda: schedule(lambda_name, {"Arn": farn, "RoleArn": to_lambda,
                                                    "Input": _TEXT}, later))
    ctx.on_cleanup(_teardown(lambda: sched.delete_schedule(Name=lambda_name, GroupName=group),
                             "ResourceNotFoundException"))
    expected = ("ValidationException",
                "JSON syntax error in input for the target: [Source: REDACTED "
                "(`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 1]")
    assert got == expected, (
        f"plain-text Input for a Lambda target was refused with {got!r}, expected {expected!r}"
    )
    pages = sched.get_paginator("list_schedules").paginate(GroupName=group)
    listed = {s["Name"] for page in pages for s in page["Schedules"]}
    assert listed == {queue_name}, (
        f"the group should hold only the SQS schedule after the refusal; it holds {len(listed)}"
    )

    as_json = json.dumps({"note": _TEXT})
    schedule(lambda_name, {"Arn": farn, "RoleArn": to_lambda, "Input": as_json}, later)
    stored = sched.get_schedule(Name=lambda_name, GroupName=group)["Target"]
    assert stored.get("Input") == as_json, f"the JSON Input read back as {stored.get('Input')!r}"

    stored_q = sched.get_schedule(Name=queue_name, GroupName=group)["Target"]
    assert stored_q.get("Input") == _TEXT, f"the SQS Input read back as {stored_q.get('Input')!r}"
    bodies: list = []
    deadline = time.monotonic() + 300
    while not bodies:
        assert time.monotonic() < deadline, "the SQS schedule delivered nothing within 300s"
        for msg in sqs.receive_message(QueueUrl=qurl, MaxNumberOfMessages=10,
                                       WaitTimeSeconds=10).get("Messages", []):
            bodies.append(msg["Body"])
            sqs.delete_message(QueueUrl=qurl, ReceiptHandle=msg["ReceiptHandle"])
    assert set(bodies) == {_TEXT}, f"the SQS target received {bodies!r}, expected the raw text"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
