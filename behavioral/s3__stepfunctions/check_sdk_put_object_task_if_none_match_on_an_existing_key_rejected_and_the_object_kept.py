"""sdk-put-object-task-if-none-match-on-an-existing-key-rejected-and-the-object-kept."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sdk-put-object-task-if-none-match-on-an-existing-key-rejected-and-the-object-kept"
GROUP = "sdk-integration"
SERVICES = ["s3", "stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _without_ids(text: str) -> str:
    """``text`` with the request ids and the SDK attempt count replaced."""
    text = re.sub(r"(Extended Request ID|Request ID): [^,;)]+", r"\1: <id>", text)
    return re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)


def _empty_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _retire_machine(sfn, arn: str) -> None:
    """DeleteStateMachine; wait until it reads DELETING or is gone.

    Its executions were synchronous and have ended, so the deletion runs nothing as the role.
    """
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + 60
    while True:
        try:
            if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("state machine neither DELETING nor gone 60 s after its delete")
        time.sleep(2)


def _retire_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _writer(ctx, sfn, name: str, definition: dict, role_arn: str) -> str:
    """An EXPRESS state machine; the create is retried only while the role cannot be assumed."""
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn, type="EXPRESS",
                tags=[{"key": "sim2real", "value": name}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
            continue
        ctx.on_cleanup(_teardown(lambda a=arn: _retire_machine(sfn, a), "StateMachineDoesNotExist"))
        return arn
    raise AssertionError("unreachable")


def _put(sfn, arn: str, payload: dict) -> dict:
    """One synchronous run, repeated only while the new role or its policy is not in effect."""
    for attempt in range(8):
        out = sfn.start_sync_execution(stateMachineArn=arn, input=json.dumps(payload))
        cause = out.get("cause") or ""
        early = out["status"] == "FAILED" and (
            "Access Denied" in cause or "AccessDenied" in cause
            or "is not authorized to assume the provided role" in cause)
        if not early or attempt == 7:
            return out
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _body(s3, bucket: str, key: str) -> tuple:
    got = s3.get_object(Bucket=bucket, Key=key)
    return got["Body"].read().decode(), got["ETag"]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """PutObject through the SDK task with IfNoneMatch * writes a new key, but on that key again
    fails as S3.S3Exception with S3's 412 refusal, and the object keeps its first body and ETag.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    bucket = ctx.unique_name("sim2real-xsvc-s3inm-").lower()
    role = ctx.unique_name("sim2real-xsvc-s3inm-role-")
    machine = ctx.unique_name("sim2real-xsvc-s3inm-sm-")

    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": bucket}]})

    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": role}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _retire_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="put-object", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:PutObject",
                       "Resource": f"arn:{role_arn.split(':')[1]}:s3:::{bucket}/*"}],
    }))

    definition = {
        "StartAt": "Put",
        "States": {
            "Put": {
                "Type": "Task",
                "Resource": "arn:aws:states:::aws-sdk:s3:putObject",
                "Parameters": {"Bucket": bucket, "Key.$": "$.key", "Body.$": "$.body",
                               "IfNoneMatch": "*"},
                "End": True,
            },
        },
    }
    arn = _writer(ctx, sfn, machine, definition, role_arn)

    # Positive control: the conditional write of a key not yet in the bucket stores it.
    first = _put(sfn, arn, {"key": "report.txt", "body": "first body"})
    assert first["status"] == "SUCCEEDED", (
        f"the first write ended {first['status']!r}: {first.get('error')!r} {first.get('cause')!r}")
    etag = json.loads(first["output"]).get("ETag")
    # The SDK task writes a string Body as its JSON text, quotes included.
    stored = json.dumps("first body")
    body, stored_etag = _body(s3, bucket, "report.txt")
    assert (body, stored_etag) == (stored, etag), (
        f"the bucket holds {body!r} with ETag {stored_etag!r}; the task returned ETag {etag!r}")

    # The same key again: S3 refuses the write and the task fails with that refusal.
    second = _put(sfn, arn, {"key": "report.txt", "body": "second body"})
    assert second["status"] == "FAILED", f"the second write ended {second['status']!r}"
    got = (second.get("error"), _without_ids(second.get("cause") or ""))
    want = (
        "S3.S3Exception",
        "At least one of the pre-conditions you specified did not hold (Service: S3, Status "
        "Code: 412, Request ID: <id>, Extended Request ID: <id>) (SDK Attempt Count: <n>)",
    )
    assert got == want, f"the second write failed with {got!r}, expected {want!r}"

    body, after_etag = _body(s3, bucket, "report.txt")
    assert (body, after_etag) == (stored, etag), (
        f"after the refused write the object reads {body!r} with ETag {after_etag!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
