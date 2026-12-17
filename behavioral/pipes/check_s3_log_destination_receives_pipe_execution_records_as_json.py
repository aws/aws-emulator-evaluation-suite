"""s3-log-destination-receives-pipe-execution-records-as-json."""
from __future__ import annotations

import gzip
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-log-destination-receives-pipe-execution-records-as-json"
GROUP = "data-plane"
SERVICES = ["pipes"]

_TAG = {"sim2real": CHECK}
_PREFIX = "pipe-logs"
_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


def _teardown(undo, *not_found: str):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 60.0))


def _absent(pipes, name: str) -> bool:
    try:
        pipes.describe_pipe(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return True
        raise
    return False


def _pipe_gone(pipes, name: str) -> None:
    """Delete the pipe and wait until DescribePipe no longer finds it."""
    try:
        pipes.delete_pipe(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        raise
    deadline = time.monotonic() + 50
    while not _absent(pipes, name):
        if time.monotonic() > deadline:
            raise AssertionError(f"pipe {name} still present 50s after DeletePipe")
        time.sleep(2)


def _empty_bucket(s3, bucket: str) -> None:
    """Delete every object version so the bucket itself can be deleted."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})


def _running(pipes, name: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        desc = pipes.describe_pipe(Name=name)
        if desc["CurrentState"] == "RUNNING":
            return desc
        if desc["CurrentState"].endswith("FAILED") or time.monotonic() > deadline:
            raise AssertionError(f"pipe is {desc['CurrentState']!r}: {desc.get('StateReason')!r}")
        time.sleep(2)


def _log_records(s3, bucket: str) -> tuple[list[str], list[dict]]:
    """Every log object key under the prefix, and every newline-delimited JSON record in them."""
    keys, records = [], []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=_PREFIX):
        for obj in page.get("Contents", []):
            keys.append(obj["Key"])
            raw = s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read()
            for line in gzip.decompress(raw).decode().splitlines():
                if line.strip():
                    records.append(json.loads(line))
    return keys, records


def _execution(records: list[dict], message_id: str) -> tuple[str, set[str]] | None:
    """The executionId whose ExecutionStarted payload holds ``message_id``, and its message types."""
    for rec in records:
        if rec.get("messageType") != "ExecutionStarted" or "payload" not in rec:
            continue
        batch = json.loads(rec["payload"])["Records"]
        if any(r.get("messageId") == message_id for r in batch):
            run_id = rec["executionId"]
            return run_id, {r.get("messageType") for r in records if r.get("executionId") == run_id}
    return None


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A pipe logging to S3 without an OutputFormat reads back json and writes gzip objects of
    newline-delimited JSON records under its prefix, tracing one message from start to success.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-pipes-logs.html"""
    s3 = ctx.client("s3")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    pipes = ctx.client("pipes")

    bucket = ctx.unique_name("sim2real-pipes-s3json-").lower()
    create_bucket = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create_bucket["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_bucket)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    urls, arns = [], []
    for prefix in ("sim2real-pipes-s3json-src-", "sim2real-pipes-s3json-dst-"):
        url = sqs.create_queue(QueueName=ctx.unique_name(prefix), tags=dict(_TAG))["QueueUrl"]
        ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *_QUEUE_GONE))
        urls.append(url)
        arns.append(sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"])
    (src_url, dst_url), (src_arn, dst_arn) = urls, arns

    role = ctx.unique_name("sim2real-pipes-s3json-role-")
    role_arn = iam.create_role(
        RoleName=role, Tags=[{"Key": "sim2real", "Value": CHECK}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "pipes.amazonaws.com"}, "Action": "sts:AssumeRole",
        }]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="queue-to-queue", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Resource": src_arn,
             "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"]},
            {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": dst_arn},
        ],
    }))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="queue-to-queue"),
                             "NoSuchEntity"))

    name = ctx.unique_name("sim2real-pipes-s3json-")
    spec = dict(
        Name=name, RoleArn=role_arn, Source=src_arn, Target=dst_arn, DesiredState="RUNNING",
        SourceParameters={"SqsQueueParameters": {"BatchSize": 1}},
        LogConfiguration={"Level": "INFO", "S3LogDestination": {
            "BucketName": bucket, "BucketOwner": ctx.account, "Prefix": _PREFIX,
        }, "IncludeExecutionData": ["ALL"]},
        Tags=dict(_TAG),
    )
    # A new role is refused as unassumable until IAM propagates it; retry that alone, bounded.
    for attempt in range(10):
        try:
            pipe_arn = pipes.create_pipe(**spec)["Arn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda: _pipe_gone(pipes, name))
    desc = _running(pipes, name, _cap(ctx, 240.0))
    dest = desc["LogConfiguration"]["S3LogDestination"]
    assert dest.get("OutputFormat") == "json", f"an S3 destination sent without OutputFormat reads back {dest!r}"

    marker = f"s3log-{uuid.uuid4().hex}"
    sent = sqs.send_message(QueueUrl=src_url, MessageBody=marker)["MessageId"]

    # Log objects are delivered in batches; poll the bucket until this message's execution is
    # logged through to ExecutionSucceeded.
    budget = _cap(ctx, 900.0)
    deadline = time.monotonic() + budget
    while True:
        keys, records = _log_records(s3, bucket)
        found = _execution(records, sent)
        if found and "ExecutionSucceeded" in found[1]:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {budget:.0f}s the logs hold {len(records)} record(s) in {len(keys)} object(s); "
                f"execution for the sent message: {found!r}"
            )
        time.sleep(2)

    folder = f"{_PREFIX}/AWSLogs/{ctx.account}/PipesLogs/{ctx.region}/{name}/"
    stray = [k for k in keys if not (k.startswith(folder) and k.endswith(".log.gz"))]
    assert not stray, f"{len(stray)} log object(s) outside <prefix>/AWSLogs/<account>/PipesLogs/<region>/<pipe>/: {stray[:2]!r}"
    foreign = {r.get("resourceArn") for r in records} - {pipe_arn}
    assert not foreign, f"log records name {len(foreign)} resource(s) other than the pipe"
    levels = {r.get("logLevel") for r in records}
    assert levels == {"INFO"}, f"an INFO-level pipe whose deliveries succeed logged levels {sorted(levels)!r}"
    wanted = {"ExecutionStarted", "TargetStageEntered", "TargetStageSucceeded", "ExecutionSucceeded"}
    assert wanted <= found[1], f"the execution logged {sorted(found[1])!r}, missing {sorted(wanted - found[1])!r}"

    bodies: list = []
    for _ in range(6):
        got = sqs.receive_message(QueueUrl=dst_url, MaxNumberOfMessages=10, WaitTimeSeconds=5).get("Messages", [])
        bodies += [json.loads(m["Body"]).get("body") for m in got]
        if marker in bodies:
            break
    assert marker in bodies, f"the logged execution's message never reached the target; got {bodies!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
