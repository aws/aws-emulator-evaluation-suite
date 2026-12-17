"""s3-log-destination-non-json-output-format-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-log-destination-non-json-output-format-rejected"
GROUP = "validation"
SERVICES = ["pipes"]

_TAG = {"sim2real": CHECK}
_UNSUPPORTED = json.dumps({"ValidationErrorFields": [{
    "Name": "LogConfiguration.S3LogDestination",
    "Message": "w3c and plain output formats are not supported by Pipes. Only json is supported as an S3 output format",
}]}, separators=(",", ":"))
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


def _refusal(fn) -> tuple[str, str]:
    """(Error.Code, Error.Message) ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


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


def _settled(pipes, name: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        desc = pipes.describe_pipe(Name=name)
        if desc["CurrentState"] == "STOPPED":
            return desc
        if desc["CurrentState"].endswith("FAILED") or time.monotonic() > deadline:
            raise AssertionError(f"pipe is {desc['CurrentState']!r}: {desc.get('StateReason')!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A pipe's S3 log destination accepts only the json output format: plain and w3c are refused
    and leave no pipe, while the same pipe with json is created and reads back json.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/pipes-reference/API_S3LogDestination.html
    """
    s3 = ctx.client("s3")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    pipes = ctx.client("pipes")

    bucket = ctx.unique_name("sim2real-pipes-s3log-").lower()
    create_bucket = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create_bucket["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_bucket)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    arns = []
    for prefix in ("sim2real-pipes-s3log-src-", "sim2real-pipes-s3log-dst-"):
        url = sqs.create_queue(QueueName=ctx.unique_name(prefix), tags=dict(_TAG))["QueueUrl"]
        ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *_QUEUE_GONE))
        arns.append(sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"])
    src_arn, dst_arn = arns

    role = ctx.unique_name("sim2real-pipes-s3log-role-")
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

    name = ctx.unique_name("sim2real-pipes-s3log-")

    def spec(fmt: str) -> dict:
        return dict(
            Name=name, RoleArn=role_arn, Source=src_arn, Target=dst_arn, DesiredState="STOPPED",
            LogConfiguration={"Level": "ERROR", "S3LogDestination": {
                "BucketName": bucket, "BucketOwner": ctx.account, "OutputFormat": fmt,
            }},
            Tags=dict(_TAG),
        )

    # The control first: it also rides out IAM propagation of the new role, bounded.
    for attempt in range(10):
        try:
            pipes.create_pipe(**spec("json"))
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda: _pipe_gone(pipes, name))
    desc = _settled(pipes, name, _cap(ctx, 240.0))
    dest = desc["LogConfiguration"]["S3LogDestination"]
    assert dest.get("OutputFormat") == "json", f"the json pipe reads back S3LogDestination {dest!r}"
    assert dest.get("BucketName") == bucket, f"the json pipe reads back bucket {dest.get('BucketName')!r}"
    _pipe_gone(pipes, name)

    for fmt in ("plain", "w3c"):
        got = _refusal(lambda f=fmt: pipes.create_pipe(**spec(f)))
        assert got == ("ValidationException", _UNSUPPORTED), f"OutputFormat={fmt} was refused with {got!r}"
        assert _absent(pipes, name), f"the refused CreatePipe with {fmt} still left a pipe under that name"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
