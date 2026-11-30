"""standard-topic-message-group-id-withheld-from-a-lambda-subscriber."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "standard-topic-message-group-id-withheld-from-a-lambda-subscriber"
GROUP = "message-group-forwarding"
SERVICES = ["lambda", "sns", "sqs"]

# The function copies each event it receives into the sink queue and always succeeds.
_HANDLER = """import json
import os

import boto3

_SQS = boto3.client("sqs")


def handler(event, context):
    try:
        _SQS.send_message(QueueUrl=os.environ["SINK_URL"], MessageBody=json.dumps(event))
    except Exception as exc:
        print("sink write failed:", type(exc).__name__)
    return {"forwarded": True}
"""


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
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


def _queue(ctx, sqs, label: str) -> tuple[str, str]:
    url = sqs.create_queue(QueueName=ctx.unique_name(f"sim2real-xsvc-grplam-{label}-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _receive(sqs, url: str) -> list[dict]:
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5,
                               AttributeNames=["All"]).get("Messages", [])
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return msgs


def _function(ctx, sink_url: str, sink_arn: str) -> tuple[str, str]:
    """(name, ARN) of the forwarding function; its role may only send to the sink."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    role = ctx.unique_name("sim2real-xsvc-grplam-role-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    send = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sqs:SendMessage", "Resource": sink_arn}]}
    iam.put_role_policy(RoleName=role, PolicyName="sink-send", PolicyDocument=json.dumps(send))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="sink-send"),
                             "NoSuchEntity"))

    name = ctx.unique_name("sim2real-xsvc-grplam-fn-")[:64]
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": buf.getvalue()}, Timeout=15, Tags={"sim2real": CHECK},
                Environment={"Variables": {"SINK_URL": sink_url}},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A freshly created role is not yet assumable by Lambda; nothing to poll for it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, fn_arn


def _warm(lam, sqs, name: str, sink_url: str) -> None:
    """Invoke directly until the sink shows the role's send permission has taken effect."""
    for attempt in range(6):
        nonce = str(uuid.uuid4())
        lam.invoke(FunctionName=name, Payload=json.dumps({"warm": nonce}).encode())
        for _ in range(3):
            if any(json.loads(m["Body"]).get("warm") == nonce for m in _receive(sqs, sink_url)):
                return
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError("the function never reached its sink queue when invoked directly")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A standard-topic publish with a MessageGroupId reaches a Lambda subscriber as an aws:sns record
    without that group ID, while a standard queue subscribed to the same topic receives the group ID.
    """
    sns, sqs, lam = ctx.client("sns"), ctx.client("sqs"), ctx.client("lambda")
    topic = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-grplam-"),
                             Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic), "NotFound"))
    sink_url, sink_arn = _queue(ctx, sqs, "sink")
    twin_url, twin_arn = _queue(ctx, sqs, "twin")
    twin_policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": twin_arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic}}}]}
    sqs.set_queue_attributes(QueueUrl=twin_url, Attributes={"Policy": json.dumps(twin_policy)})

    name, fn_arn = _function(ctx, sink_url, sink_arn)
    _warm(lam, sqs, name, sink_url)
    lam.add_permission(FunctionName=name, StatementId="sns-invoke", Action="lambda:InvokeFunction",
                       Principal="sns.amazonaws.com", SourceArn=topic)

    fn_sub = sns.subscribe(TopicArn=topic, Protocol="lambda", Endpoint=fn_arn,
                           ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=fn_sub), "NotFound"))
    q_sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=twin_arn,
                          Attributes={"RawMessageDelivery": "true"},
                          ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=q_sub), "NotFound"))

    group = f"tenant-{uuid.uuid4().hex[:10]}"
    payload = f"grouped-{uuid.uuid4()}"
    message_id = sns.publish(TopicArn=topic, Message=payload, MessageGroupId=group)["MessageId"]

    twin = []
    deadline = time.monotonic() + 90
    while not twin and time.monotonic() < deadline:
        twin = [m for m in _receive(sqs, twin_url) if m["Body"] == payload]
    assert twin, "the standard queue twin never received the publish within 90 s"
    twin_group = twin[0].get("Attributes", {}).get("MessageGroupId")
    assert twin_group == group, f"the queue twin carries MessageGroupId {twin_group!r}, not {group!r}"

    records = []
    deadline = time.monotonic() + 120
    while not records and time.monotonic() < deadline:
        for m in _receive(sqs, sink_url):
            event = json.loads(m["Body"])
            records.extend(r for r in event.get("Records", [])
                           if r.get("Sns", {}).get("MessageId") == message_id)
    assert records, "no aws:sns record for the publish reached the function within 120 s"
    record = records[0]
    head = (record.get("EventSource"), record.get("EventSubscriptionArn"))
    assert head == ("aws:sns", fn_sub), f"the record's (EventSource, subscription) is {head!r}"
    notification = record["Sns"]
    assert notification.get("Message") == payload, (
        f"the record's Sns.Message is {notification.get('Message')!r}, expected {payload!r}"
    )
    carried = sorted(k for k in (*record, *notification) if "group" in k.lower())
    assert carried == [], f"the Lambda record carries group fields {carried!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
