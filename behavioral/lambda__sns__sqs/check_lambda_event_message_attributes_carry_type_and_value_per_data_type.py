"""lambda-event-message-attributes-carry-type-and-value-per-data-type."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'lambda-event-message-attributes-carry-type-and-value-per-data-type'
GROUP = 'sns-lambda-trigger'
SERVICES = ['lambda', 'sns', 'sqs']

_TAG = {"sim2real": "lambda-event-attribute-types"}
_BLOB = bytes([0, 1, 2, 127, 128, 254, 255])

# The function forwards every event it receives to the relay queue so the check can read it.
_HANDLER = '''
import json
import time

import boto3

_RELAY = {relay!r}
_client = boto3.client("sqs")


def handler(event, context):
    last = None
    for attempt in range(6):
        try:
            _client.send_message(QueueUrl=_RELAY, MessageBody=json.dumps(event))
            return {{"forwarded": True}}
        except Exception as exc:
            last = repr(exc)
            time.sleep(2 ** min(attempt, 3))
    return {{"forwarded": False, "error": last}}
'''


def _teardown(undo, *not_found: str):
    """Run ``undo()`` as a cleanup; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, budget_s: float = 180.0) -> None:
    """Delete the function's log group until three reads in a row find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < 3:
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
        if absent < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} kept reappearing for {budget_s}s")
            time.sleep(5)


def _drop_role(iam, role: str) -> None:
    """Remove the inline policy, then the role."""
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("relay.py", source)
    return buf.getvalue()


def _create_function(lam, name: str, role_arn: str, code: bytes) -> None:
    """CreateFunction, retrying only while the new role cannot yet be assumed."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="relay.handler", Code={"ZipFile": code}, Timeout=60,
                Tags=_TAG,
            )
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assume" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("the execution role never became assumable by Lambda")


def _warm(lam, name: str) -> None:
    """Invoke synchronously until the function reports it could write to the relay queue."""
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 60})
    answer = None
    for attempt in range(8):
        resp = lam.invoke(FunctionName=name, Payload=json.dumps({"probe": attempt}).encode())
        answer = json.loads(resp["Payload"].read())
        if answer.get("forwarded") is True:
            return
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError(f"the function never reached its relay queue: {answer!r}")


def _sns_record(sqs, url: str, marker: str, budget_s: float = 150.0) -> dict:
    """The Sns object of the forwarded invocation whose Message is ``marker``."""
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        batch = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=10)
        for msg in batch.get("Messages", []):
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            event = json.loads(msg["Body"])
            for record in event.get("Records", []):
                if record.get("Sns", {}).get("Message") == marker:
                    return record
    raise AssertionError(f"no invocation carrying the published message arrived in {budget_s}s")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing",
      "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Lambda event carries each message attribute as a Type and Value pair whose Type is only
    String or Binary: Number and String.Array arrive as String, verbatim, and Binary is base64.
    """
    lam, sns, sqs = ctx.client("lambda"), ctx.client("sns"), ctx.client("sqs")
    iam, logs = ctx.client("iam"), ctx.client("logs")

    relay = ctx.unique_name("sim2real-xsvc-attrrelay-")
    relay_url = sqs.create_queue(QueueName=relay, tags=_TAG)["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=relay_url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    relay_arn = sqs.get_queue_attributes(
        QueueUrl=relay_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    role = ctx.unique_name("sim2real-xsvc-attrrole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": _TAG["sim2real"]}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: _drop_role(iam, r), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-xsvc-attrfn-")
    log_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn}"
    iam.put_role_policy(RoleName=role, PolicyName="relay", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": relay_arn},
            {"Effect": "Allow", "Action": "logs:CreateLogGroup", "Resource": log_arn},
            {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": f"{log_arn}:*"}]}))

    ctx.on_cleanup(lambda n=fn: _reap_log_group(logs, f"/aws/lambda/{n}"))
    _create_function(lam, fn, role_arn, _zip(_HANDLER.format(relay=relay_url)))
    ctx.on_cleanup(_teardown(lambda n=fn: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    fn_arn = lam.get_function(FunctionName=fn)["Configuration"]["FunctionArn"]
    _warm(lam, fn)

    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-attrtopic-"),
        Tags=[{"Key": "sim2real", "Value": _TAG["sim2real"]}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda t=topic_arn: sns.delete_topic(TopicArn=t), "NotFound"))

    lam.add_permission(FunctionName=fn, StatementId="from-own-topic",
                       Action="lambda:InvokeFunction", Principal="sns.amazonaws.com",
                       SourceArn=topic_arn)
    ctx.on_cleanup(_teardown(
        lambda n=fn: lam.remove_permission(FunctionName=n, StatementId="from-own-topic"),
        "ResourceNotFoundException"))

    sub_arn = sns.subscribe(TopicArn=topic_arn, Protocol="lambda", Endpoint=fn_arn,
                            ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub_arn: sns.unsubscribe(SubscriptionArn=s), "NotFound"))

    marker = f"attribute types {ctx.unique_name('m-')}"
    published = sns.publish(TopicArn=topic_arn, Message=marker, MessageAttributes={
        "label": {"DataType": "String", "StringValue": "blue widget"},
        "count": {"DataType": "Number", "StringValue": "-12.50"},
        "blob": {"DataType": "Binary", "BinaryValue": _BLOB},
        "colours": {"DataType": "String.Array", "StringValue": '["red", "green"]'},
    })

    record = _sns_record(sqs, relay_url, marker)
    body = record["Sns"]
    assert record.get("EventSource") == "aws:sns", (
        f"the record's EventSource was {record.get('EventSource')!r}, expected 'aws:sns'")
    assert body.get("MessageId") == published["MessageId"], (
        "the delivered MessageId differs from the one Publish returned")
    assert body.get("TopicArn") == topic_arn, "the delivered TopicArn is not the publishing topic"

    expected = {
        "label": {"Type": "String", "Value": "blue widget"},
        "count": {"Type": "String", "Value": "-12.50"},
        "blob": {"Type": "Binary", "Value": base64.b64encode(_BLOB).decode("ascii")},
        "colours": {"Type": "String", "Value": '["red", "green"]'},
    }
    got = body.get("MessageAttributes")
    assert got == expected, f"the event's MessageAttributes were {got!r}, expected {expected!r}"
    decoded = base64.b64decode(got["blob"]["Value"])
    assert decoded == _BLOB, f"the Binary value decoded to {decoded!r}, expected {_BLOB!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
