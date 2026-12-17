"""powertools-sqs-fifo-processor-holds-the-rest-of-a-group-after-a-failure."""
from __future__ import annotations

import importlib.util
import io
import json
import pathlib
import time
import zipfile

from botocore.exceptions import ClientError

from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "powertools-sqs-fifo-processor-holds-the-rest-of-a-group-after-a-failure"
GROUP = "partial-batch"
SERVICES = ["lambda"]

_SOURCE = '''
import json
import os

import boto3
from aws_lambda_powertools.utilities.batch import SqsFifoPartialProcessor, process_partial_response

_SEEN = os.environ["SEEN_QUEUE_URL"]
_sqs = boto3.client("sqs")
_fifo = SqsFifoPartialProcessor()


def _consume(record):
    attempt = int(record.attributes.approximate_receive_count)
    if record.body.startswith("bad-") and attempt == 1:
        raise RuntimeError("refused on its first delivery")
    _sqs.send_message(
        QueueUrl=_SEEN, MessageGroupId="seen",
        MessageDeduplicationId=f"{record.body}.{attempt}",
        MessageBody=json.dumps({"body": record.body, "attempt": attempt}),
    )


def handler(event, context):
    return process_partial_response(
        event=event, record_handler=_consume, processor=_fifo, context=context
    )
'''

_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                   "Principal": {"Service": "lambda.amazonaws.com"}}],
})

_GROUP_BODIES = ["first-1", "bad-2", "after-3", "after-4"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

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


def _bundle() -> bytes:
    """The handler module beside the runner's installed library and its typing dependency."""
    import aws_lambda_powertools
    import typing_extensions

    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("index.py", _SOURCE)
        single = pathlib.Path(typing_extensions.__file__)
        archive.write(single, single.name)
        pkg = pathlib.Path(aws_lambda_powertools.__file__).parent
        for path in sorted(pkg.rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts:
                archive.write(path, str(path.relative_to(pkg.parent)))
    return out.getvalue()


def _fifo_record(mid: str, body: str, queue_arn: str, region: str) -> dict:
    """An SQS FIFO record on its first delivery, as the event source mapping would pass it."""
    return {
        "messageId": mid, "receiptHandle": f"rh-{mid}", "body": body, "md5OfBody": "",
        "attributes": {"ApproximateReceiveCount": "1", "MessageGroupId": "direct",
                       "MessageDeduplicationId": mid, "SequenceNumber": "1",
                       "SentTimestamp": "1700000000000"},
        "messageAttributes": {}, "eventSource": "aws:sqs", "eventSourceARN": queue_arn,
        "awsRegion": region,
    }


def _drain(sqs, url: str) -> list:
    """Receive and delete one batch from ``url``; the decoded bodies in receive order."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get(
        "Messages", [])
    for msg in got:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return [json.loads(m["Body"]) for m in got]


def _remove_mapping(lam, uuid: str) -> None:
    """Delete the mapping once it is out of a transition, then wait until it no longer reads back."""
    for _ in range(45):
        if lam.get_event_source_mapping(UUID=uuid)["State"] not in ("Creating", "Enabling",
                                                                     "Updating", "Disabling"):
            break
        time.sleep(2)
    lam.delete_event_source_mapping(UUID=uuid)
    for _ in range(45):
        try:
            lam.get_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("the event source mapping still read back 90 s after its delete")

# timing:real-time — visibility: 15 s https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-visibility-timeout.html
@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A FIFO partial processor reports the failed record and every later one, and the FIFO queue
    mapping redelivers exactly those, so the group is still consumed in order and no ack repeats.

    Reference: https://docs.aws.amazon.com/powertools/python/latest/utilities/batch/
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/services-sqs-errorhandling.html
    """
    absent = [m for m in ("aws_lambda_powertools", "typing_extensions")
              if importlib.util.find_spec(m) is None]
    if absent:
        raise RequiredToolMissing(absent, "module")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-fifop-role-")
    fn = ctx.unique_name("sim2real-fifop-fn-")
    source = ctx.unique_name("sim2real-fifop-in-") + ".fifo"
    seen = ctx.unique_name("sim2real-fifop-seen-") + ".fifo"
    fifo = {"FifoQueue": "true"}

    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_ASSUME, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    seen_url = sqs.create_queue(QueueName=seen, Attributes=fifo, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=seen_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    source_url = sqs.create_queue(
        QueueName=source, Attributes={**fifo, "VisibilityTimeout": "15"}, tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=source_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    source_arn = sqs.get_queue_attributes(QueueUrl=source_url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    seen_arn = sqs.get_queue_attributes(QueueUrl=seen_url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]

    grants = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Resource": source_arn,
             "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes",
                        "sqs:ChangeMessageVisibility"]},
            {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": seen_arn},
            {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                           "logs:PutLogEvents"],
             "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn}*"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="queues", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="queues"),
                             "NoSuchEntity"))

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    package = _bundle()
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Handler="index.handler", Role=role_arn,
                Code={"ZipFile": package}, Timeout=10, MemorySize=256, Tags={"sim2real": CHECK},
                Environment={"Variables": {"SEEN_QUEUE_URL": seen_url}},
            )
            break
        except ClientError as exc:
            # a role created moments ago is not yet assumable by Lambda
            if "assume" not in exc.response["Error"].get("Message", "") or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    direct = {"Records": [_fifo_record(f"d{i}", body, source_arn, ctx.region)
                          for i, body in enumerate(["direct-ok", "bad-direct", "direct-held"])]}
    resp = lam.invoke(FunctionName=fn, Payload=json.dumps(direct).encode())
    reply = json.loads(resp["Payload"].read())
    assert resp.get("FunctionError") is None, f"the direct FIFO batch raised: {reply!r}"
    assert reply == {"batchItemFailures": [{"itemIdentifier": "d1"}, {"itemIdentifier": "d2"}]}, (
        f"the direct FIFO batch reported {reply!r}, expected the failed d1 and the unprocessed d2"
    )

    sent = sqs.send_message_batch(QueueUrl=source_url, Entries=[
        {"Id": str(i), "MessageBody": body, "MessageGroupId": "orders",
         "MessageDeduplicationId": body}
        for i, body in enumerate(_GROUP_BODIES)
    ])
    assert not sent.get("Failed"), f"sending the group failed: {sent['Failed']!r}"

    mapping = None
    for attempt in range(10):
        try:
            mapping = lam.create_event_source_mapping(
                EventSourceArn=source_arn, FunctionName=fn, BatchSize=10, Enabled=True,
                FunctionResponseTypes=["ReportBatchItemFailures"], Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # the inline queue grant is not yet visible to Lambda's permission probe
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    uuid = mapping["UUID"]
    ctx.on_cleanup(_teardown(lambda: _remove_mapping(lam, uuid), "ResourceNotFoundException"))

    observed: list = []
    left = ctx.time_left()
    deadline = time.monotonic() + (200.0 if left is None else max(30.0, min(200.0, left - 90)))
    while not set(_GROUP_BODIES) <= {o["body"] for o in observed}:
        if time.monotonic() > deadline:
            raise AssertionError(f"the group was not fully consumed; processed so far: {observed!r}")
        observed.extend(_drain(sqs, seen_url))

    grouped = [o for o in observed if o["body"] in _GROUP_BODIES]
    order = list(dict.fromkeys(o["body"] for o in grouped))
    assert order == _GROUP_BODIES, f"the group was first processed in the order {order!r}"
    first_ok = [o["attempt"] for o in grouped if o["body"] == "first-1"]
    assert first_ok == [1], f"the acknowledged first record was processed at attempts {first_ok!r}"
    bad = [o["attempt"] for o in grouped if o["body"] == "bad-2"]
    assert bad and min(bad) >= 2, f"the failed record was processed at attempts {bad!r}"
    for held in ("after-3", "after-4"):
        tries = [o["attempt"] for o in grouped if o["body"] == held]
        assert tries and min(tries) >= 2, (
            f"{held}, behind the failed record, was processed at attempts {tries!r}; "
            "it must only run on a redelivery"
        )

    direct_bodies = sorted({o["body"] for o in observed if o["body"] not in _GROUP_BODIES})
    assert direct_bodies == ["direct-ok"], (
        f"the direct batch processed {direct_bodies!r}; the record after the failure must be skipped"
    )
    empty = {"ApproximateNumberOfMessages": "0", "ApproximateNumberOfMessagesNotVisible": "0"}
    for _ in range(15):
        depth = sqs.get_queue_attributes(QueueUrl=source_url, AttributeNames=list(empty))[
            "Attributes"]
        if depth == empty:
            break
        time.sleep(2)
    assert depth == empty, (
        f"the source queue still holds messages after the group was consumed: {depth!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
