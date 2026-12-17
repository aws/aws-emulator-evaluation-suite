"""lambda-target-batch-holds-the-input-template-rendered-from-each-record."""
from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-target-batch-holds-the-input-template-rendered-from-each-record"
GROUP = "data-format"
SERVICES = ["lambda", "pipes", "sqs"]

_TAGS = {"sim2real": "pipes-lambda-template"}

# The function forwards the exact event it was invoked with to the observer queue.
_HANDLER = """
import json, os
import boto3

def handler(event, context):
    boto3.client("sqs").send_message(QueueUrl=os.environ["OBSERVER"], MessageBody=json.dumps(event))
    return {"ok": True}
"""

_TRUST = {"Version": "2012-10-17"}
# An SQS MessageId is a lowercase UUID.
_MESSAGE_ID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _tolerate(fn, *codes: str):
    """A teardown in which only ``codes`` say the thing is already gone."""

    def td() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return td


def _reap_log_group(logs, name: str, budget_s: float = 15.0) -> None:
    """Delete the function's log group until three reads in a row find it absent."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        listed = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in listed):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s:.0f}s")
            time.sleep(2)


def _await(fn, what: str, limit_s: float):
    stop = time.monotonic() + limit_s
    while True:
        r = fn()
        if r:
            return r
        if time.monotonic() > stop:
            raise AssertionError(f"gave up on {what} after {limit_s:.0f}s")
        time.sleep(2)


def _role(iam, ctx, service: str, statements: list) -> str:
    name = ctx.unique_name("sim2real-xsvc-lt-role-")
    trust = dict(_TRUST, Statement=[{"Effect": "Allow", "Principal": {"Service": service},
                                     "Action": "sts:AssumeRole"}])
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()])["Role"]["Arn"]
    ctx.on_cleanup(_tolerate(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_tolerate(lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="inline"),
                             "NoSuchEntity"))
    return arn


def _pipe_absent(pipes, name: str) -> None:
    """Teardown: wait, at most 40 s, for the deleted pipe to stop describing before its role goes."""
    stop = time.monotonic() + 40
    while True:
        try:
            pipes.describe_pipe(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"pipe {name} still describes 40s after its delete")
        time.sleep(2)


def _queue(sqs, ctx, prefix: str):
    url = sqs.create_queue(QueueName=ctx.unique_name(prefix), tags=_TAGS)["QueueUrl"]
    ctx.on_cleanup(_tolerate(lambda u=url: sqs.delete_queue(QueueUrl=u), "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:sim2real-[\w-]+", arn), (
        f"queue ARN shape: {arn!r}"
    )
    return url, arn


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:eventing", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A pipe's InputTemplate for a Lambda target is applied to each record: every invocation's
    event is a JSON array whose elements are the template rendered from one source record each.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-pipes-input-transformation.html
    """
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    pipes = ctx.client("pipes")

    source_url, source_arn = _queue(sqs, ctx, "sim2real-xsvc-lt-src-")
    observer_url, observer_arn = _queue(sqs, ctx, "sim2real-xsvc-lt-obs-")

    fn_name = ctx.unique_name("sim2real-xsvc-lt-fn-")
    partition = observer_arn.split(":")[1]
    fn_role = _role(iam, ctx, "lambda.amazonaws.com", [
        {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": observer_arn},
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn_name}:*"},
    ])
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _HANDLER)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn_name, Runtime="python3.12", Role=fn_role, Handler="index.handler",
                Code={"ZipFile": buf.getvalue()}, Timeout=30, Tags=_TAGS,
                Environment={"Variables": {"OBSERVER": observer_url}},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # Lambda refuses a role it cannot yet assume while IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 10))
    ctx.on_cleanup(_tolerate(lambda: lam.delete_function(FunctionName=fn_name), "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:[^:]+:lambda:{re.escape(ctx.region)}:{ctx.account}:function:{re.escape(fn_name)}",
                        fn_arn), f"function ARN shape: {fn_arn!r}"
    lam.get_waiter("function_active_v2").wait(FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    pipe_role = _role(iam, ctx, "pipes.amazonaws.com", [
        {"Effect": "Allow", "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"],
         "Resource": source_arn},
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn},
    ])
    pipe = ctx.unique_name("sim2real-xsvc-lt-pipe-")
    ctx.on_cleanup(lambda: _pipe_absent(pipes, pipe))
    ctx.on_cleanup(_tolerate(lambda: pipes.delete_pipe(Name=pipe), "NotFoundException"))
    for attempt in range(10):
        try:
            pipes.create_pipe(
                Name=pipe, RoleArn=pipe_role, Source=source_arn, Target=fn_arn, Tags=_TAGS,
                SourceParameters={"SqsQueueParameters": {"BatchSize": 10, "MaximumBatchingWindowInSeconds": 5}},
                TargetParameters={"InputTemplate": '{"id": <$.messageId>, "item": <$.body.item>, "fixed": "per-record"}',
                                  "LambdaFunctionParameters": {"InvocationType": "REQUEST_RESPONSE"}},
            )
            break
        except ClientError as exc:
            # The pipes service may not assume a role IAM has not propagated yet.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 10))

    def running():
        st = pipes.describe_pipe(Name=pipe)["CurrentState"]
        assert st not in ("CREATE_FAILED", "START_FAILED"), f"pipe ended {st!r}"
        return st == "RUNNING"

    _await(running, "the pipe running", 300)

    items = {f"item-{i}-{uuid.uuid4()}" for i in range(3)}
    sent = sqs.send_message_batch(QueueUrl=source_url, Entries=[
        {"Id": str(i), "MessageBody": json.dumps({"item": it})} for i, it in enumerate(sorted(items))
    ])
    assert not sent.get("Failed"), f"SendMessageBatch failed entries: {sent.get('Failed')!r}"
    for m in sent["Successful"]:
        assert re.fullmatch(_MESSAGE_ID, m["MessageId"]), f"SendMessageBatch MessageId shape: {m['MessageId']!r}"
    by_entry = dict(enumerate(sorted(items)))
    expected = {m["MessageId"]: by_entry[int(m["Id"])] for m in sent["Successful"]}

    events: list = []

    def collect():
        got = sqs.receive_message(QueueUrl=observer_url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
        for m in got.get("Messages", []):
            events.append(json.loads(m["Body"]))
            sqs.delete_message(QueueUrl=observer_url, ReceiptHandle=m["ReceiptHandle"])
        seen = {e.get("id") for ev in events if isinstance(ev, list) for e in ev if isinstance(e, dict)}
        return set(expected) <= seen

    _await(collect, "every record reaching the function", 240)

    assert all(isinstance(ev, list) and ev for ev in events), (
        f"an invocation event is not a non-empty JSON array: {[type(ev).__name__ for ev in events]!r}"
    )
    elements = [e for ev in events for e in ev]
    wanted = [{"id": mid, "item": it, "fixed": "per-record"} for mid, it in expected.items()]
    unexpected = [e for e in elements if e not in wanted]
    assert unexpected == [], f"array element(s) not rendered from a single record: {unexpected!r}"
    assert {e["id"] for e in elements} == set(expected), (
        f"the arrays carry {len({e['id'] for e in elements})} distinct records, expected {len(expected)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
