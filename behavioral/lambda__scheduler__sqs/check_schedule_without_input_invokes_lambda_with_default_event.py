"""schedule-without-input-invokes-lambda-with-default-event."""
from __future__ import annotations

import datetime
import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "schedule-without-input-invokes-lambda-with-default-event"
GROUP = "scheduler-lambda-payload"
SERVICES = ["lambda", "scheduler", "sqs"]

_MARK = "scheduler-default-event"

# The handler forwards the event it was given to the check's queue and always returns success.
_RELAY = '''
import json
import os

import boto3

_sqs = boto3.client("sqs")


def handler(event, context):
    try:
        _sqs.send_message(QueueUrl=os.environ["RELAY_QUEUE_URL"],
                          MessageBody=json.dumps({"event": event, "kind": type(event).__name__}))
    except Exception as exc:
        return {"relayed": False, "why": type(exc).__name__}
    return {"relayed": True}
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


def _role(ctx, iam, name: str, principal: str, action: str, resource: str) -> str:
    """A role ``principal`` may assume, allowed exactly ``action`` on ``resource``."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    if principal == "lambda.amazonaws.com":
        trust["Statement"][0].pop("Condition")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": _MARK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="only-action", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": action, "Resource": resource}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name,
                                                            PolicyName="only-action"),
                             "NoSuchEntity"))
    return arn


def _drain(sqs, url: str, until, budget_s: float) -> list:
    """Receive and delete relayed records until ``until(records)`` holds; raise past the budget."""
    records: list = []
    deadline = time.monotonic() + budget_s
    while not until(records):
        if time.monotonic() > deadline:
            raise AssertionError(f"relay queue held only {records!r} after {budget_s:.0f}s")
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=10)
        for msg in got.get("Messages", []):
            records.append(json.loads(msg["Body"]))
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return records


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A one-time schedule whose Lambda target sets no Input invokes the function with
    Scheduler's default notification (source aws.scheduler, detail "{}", the schedule's ARN),
    while a twin firing at the same instant with an Input hands over exactly that object.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    sched = ctx.client("scheduler")
    sqs = ctx.client("sqs")

    queue = ctx.unique_name("sim2real-xsvc-relay-")
    url = sqs.create_queue(QueueName=queue, tags={"sim2real": _MARK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]

    fn_name = ctx.unique_name("sim2real-xsvc-relayfn-")
    fn_arn_expected = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    fn_role = _role(ctx, iam, ctx.unique_name("sim2real-xsvc-relayfn-r-"),
                    "lambda.amazonaws.com", "sqs:SendMessage", queue_arn)
    sched_role = _role(ctx, iam, ctx.unique_name("sim2real-xsvc-relaysch-r-"),
                       "scheduler.amazonaws.com", "lambda:InvokeFunction", fn_arn_expected)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("relay.py", _RELAY)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn_name, Runtime="python3.13", Role=fn_role,
                Handler="relay.handler", Code={"ZipFile": buf.getvalue()}, Timeout=15,
                Environment={"Variables": {"RELAY_QUEUE_URL": url}},
                Tags={"sim2real": _MARK})["FunctionArn"]
            break
        except ClientError as exc:
            # Lambda refuses a role it cannot assume yet; IAM propagation settles within seconds.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn_name,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    assert fn_arn == fn_arn_expected, "the created function's ARN does not follow its name"

    # Prove the relay can reach the queue before any schedule fires at it.
    for attempt in range(8):
        reply = json.loads(lam.invoke(FunctionName=fn_name,
                                      Payload=json.dumps({"probe": True}))["Payload"].read())
        if reply.get("relayed"):
            break
        assert attempt < 7, f"the relay never reached its queue: last reply {reply!r}"
        time.sleep(min(2 ** attempt, 15))
    _drain(sqs, url, lambda recs: any(r["event"] == {"probe": True} for r in recs), 60)

    group = ctx.unique_name("sim2real-xsvc-grp-")
    sched.create_schedule_group(Name=group, Tags=[{"Key": "sim2real", "Value": _MARK}])
    ctx.on_cleanup(_teardown(lambda: sched.delete_schedule_group(Name=group),
                             "ResourceNotFoundException"))

    # Both schedules fire at the first whole UTC second at least 15 s away.
    soon = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=15)
    fire_at = (soon.replace(microsecond=0) + datetime.timedelta(seconds=1)).strftime(
        "%Y-%m-%dT%H:%M:%S")
    explicit = {"origin": "explicit-input", "fire_at": fire_at}
    bare_name = ctx.unique_name("sim2real-xsvc-bare-")
    given_name = ctx.unique_name("sim2real-xsvc-given-")
    arns = {}
    for name, target in (
        (bare_name, {"Arn": fn_arn, "RoleArn": sched_role}),
        (given_name, {"Arn": fn_arn, "RoleArn": sched_role, "Input": json.dumps(explicit)}),
    ):
        arns[name] = sched.create_schedule(
            Name=name, GroupName=group, ScheduleExpression=f"at({fire_at})",
            ScheduleExpressionTimezone="UTC", FlexibleTimeWindow={"Mode": "OFF"},
            Target=target, State="ENABLED", ActionAfterCompletion="NONE")["ScheduleArn"]
        ctx.on_cleanup(_teardown(lambda n=name: sched.delete_schedule(Name=n, GroupName=group),
                                 "ResourceNotFoundException"))

    stored = sched.get_schedule(Name=bare_name, GroupName=group)["Target"]
    assert "Input" not in stored, f"a schedule created without Input reads back {stored!r}"

    records = _drain(sqs, url, lambda recs: len(recs) >= 2, 300)
    given = [r for r in records if r["event"] == explicit]
    other = [r for r in records if r["event"] != explicit]
    assert given and given[0]["kind"] == "dict", (
        f"the Input schedule did not hand over its object; relayed {records!r}"
    )
    assert other, f"the schedule without Input invoked nothing; relayed {records!r}"
    event = other[0]["event"]
    assert other[0]["kind"] == "dict", f"the default event arrived as {other[0]['kind']!r}"
    assert set(event) == {"version", "id", "detail-type", "source", "account", "time", "region",
                          "resources", "detail"}, f"default event keys were {sorted(event)!r}"
    fixed = {k: event[k] for k in ("version", "detail-type", "source", "detail")}
    assert fixed == {"version": "0", "detail-type": "Scheduled Event", "source": "aws.scheduler",
                     "detail": "{}"}, f"default event fields were {fixed!r}"
    assert (event["account"], event["region"]) == (ctx.account, ctx.region), (
        "the default event names another account or region"
    )
    assert event["resources"] == [arns[bare_name]], (
        f"the default event lists {len(event['resources'])} resource(s), not the one schedule"
    )
    assert re.fullmatch(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", event["id"]), (
        "the default event id is not a UUID"
    )
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", event["time"]), (
        f"default event time {event['time']!r} is not an ISO-8601 UTC second"
    )
    assert event["time"] >= f"{fire_at}Z", (
        f"the default event time {event['time']!r} precedes the schedule's at() {fire_at!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
