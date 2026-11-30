"""powertools-sqs-batch-processor-returns-only-failed-records."""
from __future__ import annotations

import importlib.util
import io
import json
import os
import time
import zipfile

from botocore.exceptions import ClientError

from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "powertools-sqs-batch-processor-returns-only-failed-records"
GROUP = "partial-batch"
SERVICES = ["lambda"]


_HANDLER = '''
from aws_lambda_powertools.utilities.batch import BatchProcessor, EventType, process_partial_response

_processor = BatchProcessor(event_type=EventType.SQS)


def _one(record):
    if record.body.startswith("poison"):
        raise ValueError("record refused by the handler")
    return record.body


def handler(event, context):
    return process_partial_response(
        event=event, record_handler=_one, processor=_processor, context=context
    )
'''

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}

_BODIES = ("parcel-a", "poison-b", "parcel-c", "parcel-d")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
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


def _package() -> bytes:
    """A zip of the handler plus the runner's own copies of the library and its one dependency."""
    import aws_lambda_powertools
    import typing_extensions

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
        for module in (aws_lambda_powertools, typing_extensions):
            if os.path.basename(module.__file__) != "__init__.py":
                zf.write(module.__file__, os.path.basename(module.__file__))
                continue
            package = os.path.dirname(module.__file__)
            for root, dirs, files in os.walk(package):
                dirs[:] = [d for d in dirs if d != "__pycache__"]
                for name in files:
                    path = os.path.join(root, name)
                    zf.write(path, os.path.relpath(path, os.path.dirname(package)))
    return buf.getvalue()


def _retry_propagation(call, needle: str):
    """Run ``call``, retrying only while a fresh role or grant is not yet visible to Lambda."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or needle not in msg:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError(f"Lambda kept refusing the new execution role ({needle!r})")


def _sqs_record(message_id: str, body: str, queue_arn: str, region: str) -> dict:
    return {
        "messageId": message_id, "receiptHandle": f"handle-{message_id}", "body": body,
        "attributes": {"ApproximateReceiveCount": "1", "SentTimestamp": "1700000000000"},
        "messageAttributes": {}, "md5OfBody": "", "eventSource": "aws:sqs",
        "eventSourceARN": queue_arn, "awsRegion": region,
    }


def _depth(sqs, url) -> tuple:
    attrs = sqs.get_queue_attributes(
        QueueUrl=url,
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    return (int(attrs["ApproximateNumberOfMessages"]),
            int(attrs["ApproximateNumberOfMessagesNotVisible"]))


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s`` cut to the time left less ``reserve_s``, at least half of it."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _settle(sqs, url, want: tuple, *, budget_s: float, what: str,
            cap_s: float | None = None) -> None:
    """Poll until three consecutive depth reads equal ``want``; raise with the last read."""
    deadline = time.monotonic() + budget_s
    streak, last = 0, None
    while streak < 3:
        last = _depth(sqs, url)
        streak = streak + 1 if last == want else 0
        if streak < 3:
            if time.monotonic() > deadline:
                if cap_s is not None and budget_s < cap_s:
                    raise TimeoutError(
                        f"{what}: depth stayed {last!r}: the run budget ended first; not graded"
                    )
                raise AssertionError(f"{what}: depth stayed {last!r}, expected {want!r}")
            time.sleep(2)


def _drop_mapping(lam, uuid: str) -> None:
    lam.delete_event_source_mapping(UUID=uuid)
    deadline = time.monotonic() + 45
    while True:
        try:
            lam.get_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the event source mapping was still present 45 s after its delete")
        time.sleep(2)


# timing:real-time — visibility: 24 s https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-visibility-timeout.html
@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A batch-processor handler names only its failed records in batchItemFailures; the queue
    mapping deletes the acknowledged messages and keeps redelivering the failed one to its DLQ.

    Reference: https://docs.aws.amazon.com/powertools/python/latest/utilities/batch/
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/services-sqs-errorhandling.html
    """
    missing = [m for m in ("aws_lambda_powertools", "typing_extensions")
               if importlib.util.find_spec(m) is None]
    if missing:
        raise RequiredToolMissing(missing, "module")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-batchp-role-")
    fn = ctx.unique_name("sim2real-batchp-fn-")
    source_name = ctx.unique_name("sim2real-batchp-src-")
    dlq_name = ctx.unique_name("sim2real-batchp-dlq-")

    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    source_arn = f"arn:aws:sqs:{ctx.region}:{ctx.account}:{source_name}"
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes",
                        "sqs:ChangeMessageVisibility"],
             "Resource": source_arn},
            {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn}:*"},
            {"Effect": "Allow", "Action": "logs:CreateLogGroup", "Resource": "*"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="consume", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="consume"),
                             "NoSuchEntity"))

    dlq_url = sqs.create_queue(QueueName=dlq_name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=dlq_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    dlq_arn = sqs.get_queue_attributes(QueueUrl=dlq_url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    source_url = sqs.create_queue(
        QueueName=source_name, tags={"sim2real": CHECK},
        Attributes={
            "VisibilityTimeout": "12",
            "RedrivePolicy": json.dumps({"deadLetterTargetArn": dlq_arn, "maxReceiveCount": "2"}),
        },
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=source_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    code = _package()
    _retry_propagation(lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.13", Handler="index.handler", Role=role_arn,
        Code={"ZipFile": code}, Timeout=6, MemorySize=256, Architectures=["x86_64"],
        Tags={"sim2real": CHECK},
    ), "assume")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    event = {"Records": [_sqs_record(f"m-{i}", body, source_arn, ctx.region)
                         for i, body in enumerate(_BODIES)]}
    out = lam.invoke(FunctionName=fn, Payload=json.dumps(event).encode())
    reply = json.loads(out["Payload"].read())
    assert out.get("FunctionError") is None, f"the mixed batch raised: {reply!r}"
    assert reply == {"batchItemFailures": [{"itemIdentifier": "m-1"}]}, (
        f"the mixed batch reported {reply!r}, expected only the poison record m-1"
    )
    clean = {"Records": [r for r in event["Records"] if not r["body"].startswith("poison")]}
    out = lam.invoke(FunctionName=fn, Payload=json.dumps(clean).encode())
    reply = json.loads(out["Payload"].read())
    assert out.get("FunctionError") is None and reply == {"batchItemFailures": []}, (
        f"an all-success batch returned {out.get('FunctionError')!r} {reply!r}"
    )

    for body in _BODIES:
        sqs.send_message(QueueUrl=source_url, MessageBody=body)

    mapping = _retry_propagation(lambda: lam.create_event_source_mapping(
        EventSourceArn=source_arn, FunctionName=fn, BatchSize=10, Enabled=True,
        FunctionResponseTypes=["ReportBatchItemFailures"], Tags={"sim2real": CHECK},
    ), "permissions")
    uuid = mapping["UUID"]
    ctx.on_cleanup(_teardown(lambda: _drop_mapping(lam, uuid), "ResourceNotFoundException"))
    assert mapping["FunctionResponseTypes"] == ["ReportBatchItemFailures"], (
        f"the mapping stored FunctionResponseTypes {mapping['FunctionResponseTypes']!r}"
    )

    _settle(sqs, dlq_url, (1, 0), budget_s=_budget_s(ctx, 240.0, 90),
            what="the dead-letter queue", cap_s=240.0)
    _settle(sqs, source_url, (0, 0), budget_s=_budget_s(ctx, 120.0, 90),
            what="the source queue", cap_s=120.0)

    got = sqs.receive_message(
        QueueUrl=dlq_url, MaxNumberOfMessages=10, WaitTimeSeconds=5,
        MessageSystemAttributeNames=["ApproximateReceiveCount"],
    ).get("Messages", [])
    bodies = sorted(m["Body"] for m in got)
    assert bodies == ["poison-b"], f"the dead-letter queue held {bodies!r}, expected only poison-b"
    received = int(got[0]["Attributes"]["ApproximateReceiveCount"])
    assert received >= 3, (
        f"the failed record reached the DLQ with receive count {received}, so it was not "
        "redelivered to the function after each reported failure"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
