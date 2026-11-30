"""partial-batch-redrive-withholds-successes-and-moves-the-reported-message-intact."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "partial-batch-redrive-withholds-successes-and-moves-the-reported-message-intact"
GROUP = "partial-batch-redrive"
SERVICES = ["lambda", "sqs"]

_HANDLER = '''
def handler(event, context):
    failed = []
    for record in event["Records"]:
        verdict = record.get("messageAttributes", {}).get("verdict", {}).get("stringValue")
        if verdict == "reject":
            failed.append({"itemIdentifier": record["messageId"]})
    return {"batchItemFailures": failed}
'''

_VISIBILITY_S = 10
_MAX_RECEIVES = 2
_KEEP_BODIES = ["keep-alpha", "keep-bravo", "keep-charlie"]
_REJECT_BODY = "reject-delta"
_REJECT_ATTRS = {
    "verdict": {"DataType": "String", "StringValue": "reject"},
    "weight": {"DataType": "Number", "StringValue": "42"},
    "blob": {"DataType": "Binary", "BinaryValue": b"\x00\x7f\xfe\x10"},
}


def _left(ctx, cap_s: float) -> float:
    """A wait's budget: ``cap_s``, cut to what the run has left less a margin for cleanup."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 20.0))


def _swallow(undo, *gone: str):
    """Run ``undo`` as a cleanup that returns only when the resource is already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _drop_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _drop_mapping(lam, uuid: str) -> None:
    lam.delete_event_source_mapping(UUID=uuid)
    deadline = time.monotonic() + 45.0
    while time.monotonic() < deadline:
        try:
            lam.get_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"event source mapping {uuid} still present 45 s after its delete")


def _retry_on(fn, code: str, attempts: int = 8):
    """Call ``fn``, backing off while IAM propagation makes AWS answer ``code``."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == attempts - 1:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 10.0)
    raise AssertionError("unreachable")


def _queue_depth(sqs, url: str) -> int:
    attrs = sqs.get_queue_attributes(
        QueueUrl=url,
        AttributeNames=[
            "ApproximateNumberOfMessages",
            "ApproximateNumberOfMessagesNotVisible",
            "ApproximateNumberOfMessagesDelayed",
        ],
    )["Attributes"]
    return sum(int(v) for v in attrs.values())


# timing:real-time — visibility: 10 s https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-visibility-timeout.html
@tags("axis:negative-delivery", "cap:c3", "cap:c4", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A message the handler names in batchItemFailures reaches the redrive queue with its id, body,
    attributes and source queue ARN, while the batch's other messages are deleted and never arrive.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/services-sqs-errorhandling.html
    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-dead-letter-queues.html
    """
    lam = ctx.client("lambda")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    tag = {"sim2real": CHECK}

    dlq_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-pbr-dlq-"), tags=tag)["QueueUrl"]
    ctx.on_cleanup(_swallow(lambda: sqs.delete_queue(QueueUrl=dlq_url),
                            "AWS.SimpleQueueService.NonExistentQueue"))
    dlq_arn = sqs.get_queue_attributes(QueueUrl=dlq_url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]

    src_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-pbr-src-"),
        Attributes={
            "VisibilityTimeout": str(_VISIBILITY_S),
            "RedrivePolicy": json.dumps(
                {"deadLetterTargetArn": dlq_arn, "maxReceiveCount": str(_MAX_RECEIVES)}),
        },
        tags=tag,
    )["QueueUrl"]
    ctx.on_cleanup(_swallow(lambda: sqs.delete_queue(QueueUrl=src_url),
                            "AWS.SimpleQueueService.NonExistentQueue"))
    src_arn = sqs.get_queue_attributes(QueueUrl=src_url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]

    role = ctx.unique_name("sim2real-xsvc-pbr-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_swallow(lambda: _drop_role(iam, role), "NoSuchEntity"))
    consume = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes",
                   "sqs:ChangeMessageVisibility"],
        "Resource": src_arn}]}
    iam.put_role_policy(RoleName=role, PolicyName="consume-source",
                        PolicyDocument=json.dumps(consume))

    fn = ctx.unique_name("sim2real-xsvc-pbr-fn-")
    _retry_on(lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.13", Handler="index.handler", Role=role_arn,
        Code={"ZipFile": _zip(_HANDLER)}, Timeout=5, MemorySize=128, Tags=tag,
    ), "InvalidParameterValueException")
    ctx.on_cleanup(_swallow(lambda: lam.delete_function(FunctionName=fn),
                            "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    esm = _retry_on(lambda: lam.create_event_source_mapping(
        FunctionName=fn, EventSourceArn=src_arn, BatchSize=10,
        FunctionResponseTypes=["ReportBatchItemFailures"],
    ), "InvalidParameterValueException")
    uuid = esm["UUID"]
    ctx.on_cleanup(_swallow(lambda: _drop_mapping(lam, uuid), "ResourceNotFoundException"))

    deadline = time.monotonic() + _left(ctx, 180.0)
    state = esm["State"]
    while state != "Enabled":
        assert time.monotonic() < deadline, f"mapping never reached Enabled; last state {state!r}"
        time.sleep(2)
        state = lam.get_event_source_mapping(UUID=uuid)["State"]

    sent_reject = sqs.send_message(QueueUrl=src_url, MessageBody=_REJECT_BODY,
                                   MessageAttributes=_REJECT_ATTRS)
    for body in _KEEP_BODIES:
        sqs.send_message(QueueUrl=src_url, MessageBody=body, MessageAttributes={
            "verdict": {"DataType": "String", "StringValue": "accept"}})

    moved: list[dict] = []
    deadline = time.monotonic() + _left(ctx, 240.0)
    while not any(m["Body"] == _REJECT_BODY for m in moved):
        assert time.monotonic() < deadline, (
            f"the reported message never reached the redrive queue; it held {moved!r}")
        got = sqs.receive_message(QueueUrl=dlq_url, MaxNumberOfMessages=10, WaitTimeSeconds=5,
                                  MessageAttributeNames=["All"],
                                  MessageSystemAttributeNames=["All"])
        for m in got.get("Messages", []):
            moved.append(m)
            sqs.delete_message(QueueUrl=dlq_url, ReceiptHandle=m["ReceiptHandle"])

    # Every success is deleted from the source, so none of them can reach the redrive queue later.
    deadline = time.monotonic() + _left(ctx, 120.0)
    depth = _queue_depth(sqs, src_url)
    while depth != 0:
        assert time.monotonic() < deadline, (
            f"the source queue still holds {depth} message(s) after the batch was handled")
        time.sleep(2)
        depth = _queue_depth(sqs, src_url)
    tail = sqs.receive_message(QueueUrl=dlq_url, MaxNumberOfMessages=10, WaitTimeSeconds=10)
    moved.extend(tail.get("Messages", []))

    bodies = sorted(m["Body"] for m in moved)
    assert bodies == [_REJECT_BODY], (
        f"the redrive queue must hold only the reported message, it held bodies {bodies!r}")
    dead = moved[0]
    assert dead["MessageId"] == sent_reject["MessageId"], (
        "the redriven copy must keep the MessageId SendMessage returned; ids differ "
        f"(lengths {len(dead['MessageId'])} and {len(sent_reject['MessageId'])})")
    assert dead["MD5OfBody"] == sent_reject["MD5OfMessageBody"], (
        f"body digest changed on redrive: {dead['MD5OfBody']!r} vs {sent_reject['MD5OfMessageBody']!r}")
    got_attrs = {
        k: {f: v for f, v in a.items() if f in ("DataType", "StringValue", "BinaryValue")}
        for k, a in dead.get("MessageAttributes", {}).items()
    }
    assert got_attrs == _REJECT_ATTRS, (
        f"message attributes must survive the redrive unchanged, got {got_attrs!r}")
    assert dead["MD5OfMessageAttributes"] == sent_reject["MD5OfMessageAttributes"], (
        "attribute digest changed on redrive: "
        f"{dead['MD5OfMessageAttributes']!r} vs {sent_reject['MD5OfMessageAttributes']!r}")
    source = dead.get("Attributes", {}).get("DeadLetterQueueSourceArn")
    assert source == src_arn, (
        f"DeadLetterQueueSourceArn must name the source queue, got {source!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
