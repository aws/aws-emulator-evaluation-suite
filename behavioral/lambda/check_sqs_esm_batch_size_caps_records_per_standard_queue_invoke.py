"""sqs-esm-batch-size-caps-records-per-standard-queue-invoke."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sqs-esm-batch-size-caps-records-per-standard-queue-invoke"
GROUP = "event-source-mapping"
SERVICES = ["lambda"]

_BATCH = 3
_MESSAGES = 30
_WINDOW_S = 5

_HANDLER_SRC = """\
import json
import os

import boto3

_out = boto3.client("sqs")


def handler(event, context):
    records = event["Records"]
    report = {"count": len(records), "bodies": [r["body"] for r in records]}
    _out.send_message(QueueUrl=os.environ["REPORT_QUEUE"], MessageBody=json.dumps(report))
    return {}
"""

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _undo(fn, *gone_codes: str):
    """A cleanup that calls ``fn`` and treats only the named not-found codes as already gone."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _package() -> bytes:
    """The handler zipped with a fixed timestamp so the archive bytes are reproducible."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        entry = zipfile.ZipInfo("app.py", date_time=(2020, 1, 1, 0, 0, 0))
        entry.external_attr = 0o644 << 16
        zf.writestr(entry, _HANDLER_SRC)
    return buf.getvalue()


def _drop_log_group(logs, name: str, budget_s: float = 20.0) -> None:
    """Remove the function's log group until three reads in a row find it absent."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            _undo(lambda: logs.delete_log_group(logGroupName=name), "ResourceNotFoundException")()
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} kept reappearing for {budget_s}s")
            time.sleep(2)


def _remove_esm(lam, uuid: str) -> None:
    """Delete the mapping and wait until GetEventSourceMapping no longer finds it."""
    _undo(lambda: lam.delete_event_source_mapping(UUID=uuid), "ResourceNotFoundException")()
    deadline = time.monotonic() + 30
    while True:
        try:
            lam.get_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("event source mapping still present 30s after its delete")
        time.sleep(2)


def _with_role_retry(call):
    """Run ``call`` again while a new execution role is still propagating; at most 10 tries."""
    pause = 1.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            if "role" not in err.get("Message", "").lower():
                raise
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
    raise AssertionError("unreachable")


def _until(read, what: str, budget_s: float):
    """Poll ``read`` until it returns something truthy; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {budget_s}s waiting for {what}")
        time.sleep(2)


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:eventing",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """An SQS mapping on a standard queue with BatchSize 3 and a batching window, started over a
    backlog, hands the function full three-record batches and never more than three records in one
    invocation, and every queued message still reaches the function once drained.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_CreateEventSourceMapping.html
    """
    lam = ctx.client("lambda")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    src_name = ctx.unique_name("sim2real-bsz-src-")
    out_name = ctx.unique_name("sim2real-bsz-out-")
    role_name = ctx.unique_name("sim2real-bsz-role-")
    fn = ctx.unique_name("sim2real-bsz-fn-")

    src_url = sqs.create_queue(
        QueueName=src_name, Attributes={"VisibilityTimeout": "60"}, tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_undo(lambda: sqs.delete_queue(QueueUrl=src_url),
                         "AWS.SimpleQueueService.NonExistentQueue"))
    out_url = sqs.create_queue(QueueName=out_name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_undo(lambda: sqs.delete_queue(QueueUrl=out_url),
                         "AWS.SimpleQueueService.NonExistentQueue"))
    src_arn = sqs.get_queue_attributes(QueueUrl=src_url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    out_arn = sqs.get_queue_attributes(QueueUrl=out_url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]

    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Resource": src_arn,
             "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"]},
            {"Effect": "Allow", "Resource": out_arn, "Action": "sqs:SendMessage"},
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="queues", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="queues"),
                         "NoSuchEntity"))

    sent = {f"record-{i:02d}" for i in range(_MESSAGES)}
    ordered = sorted(sent)
    for start in range(0, _MESSAGES, 10):
        batch = sqs.send_message_batch(
            QueueUrl=src_url,
            Entries=[{"Id": body, "MessageBody": body} for body in ordered[start:start + 10]],
        )
        assert not batch.get("Failed"), f"seeding the source queue failed: {batch.get('Failed')!r}"

    ctx.on_cleanup(lambda: _drop_log_group(logs, f"/aws/lambda/{fn}"))
    _with_role_retry(lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="app.handler",
        Code={"ZipFile": _package()}, Timeout=20, Tags={"sim2real": CHECK},
        Environment={"Variables": {"REPORT_QUEUE": out_url}},
    ))
    ctx.on_cleanup(_undo(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    _until(lambda: lam.get_function_configuration(FunctionName=fn)["State"] == "Active",
           "the function to become Active", 120)

    esm = _with_role_retry(lambda: lam.create_event_source_mapping(
        EventSourceArn=src_arn, FunctionName=fn, BatchSize=_BATCH, Enabled=True,
        MaximumBatchingWindowInSeconds=_WINDOW_S, Tags={"sim2real": CHECK},
    ))
    uuid = esm["UUID"]
    ctx.on_cleanup(lambda: _remove_esm(lam, uuid))

    stored = lam.get_event_source_mapping(UUID=uuid)
    assert stored["BatchSize"] == _BATCH, (
        f"GetEventSourceMapping reports BatchSize {stored['BatchSize']!r}, expected {_BATCH}"
    )
    assert stored.get("MaximumBatchingWindowInSeconds") == _WINDOW_S, (
        f"GetEventSourceMapping reports MaximumBatchingWindowInSeconds "
        f"{stored.get('MaximumBatchingWindowInSeconds')!r}, expected {_WINDOW_S}"
    )

    reports: list[dict] = []
    seen: set[str] = set()

    def drain() -> bool:
        got = sqs.receive_message(QueueUrl=out_url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
        msgs = got.get("Messages", [])
        if msgs:
            reports.extend(json.loads(m["Body"]) for m in msgs)
            done = sqs.delete_message_batch(QueueUrl=out_url, Entries=[
                {"Id": str(i), "ReceiptHandle": m["ReceiptHandle"]} for i, m in enumerate(msgs)
            ])
            assert not done.get("Failed"), f"deleting read reports failed: {done.get('Failed')!r}"
        for r in reports:
            seen.update(r["bodies"])
        return seen >= sent

    _until(drain, f"all {_MESSAGES} records to reach the function", 240)

    sizes = [r["count"] for r in reports]
    assert all(1 <= n <= _BATCH for n in sizes), (
        f"with BatchSize {_BATCH} every invocation must carry 1..{_BATCH} records; got sizes {sizes!r}"
    )
    assert all(r["count"] == len(r["bodies"]) for r in reports), (
        f"an invocation's record count disagrees with its bodies: {reports!r}"
    )
    assert seen == sent, f"the function saw bodies {sorted(seen)!r}, expected {sorted(sent)!r}"
    assert _BATCH in sizes, (
        f"a {_MESSAGES}-message backlog with a {_WINDOW_S}s batching window must fill at least one "
        f"{_BATCH}-record batch; got sizes {sizes!r}"
    )

    def source_empty() -> bool:
        attrs = sqs.get_queue_attributes(
            QueueUrl=src_url,
            AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
        )["Attributes"]
        return attrs["ApproximateNumberOfMessages"] == "0" and (
            attrs["ApproximateNumberOfMessagesNotVisible"] == "0")

    _until(source_empty, "the source queue to drain after successful batches", 120)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
