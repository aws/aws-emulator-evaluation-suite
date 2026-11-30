"""aws-sdk-s3-list-head-copy-tasks-return-service-results."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "aws-sdk-s3-list-head-copy-tasks-return-service-results"
GROUP = "service_integration"
SERVICES = ['s3', 'stepfunctions']

_SFN_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _role(ctx, statements=None):
    """An execution role for this check's state machine, with an optional inline policy."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-sfn-role-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_SFN_TRUST)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName="task", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": statements}))
        ctx.on_cleanup(_teardown(
            lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="task"), "NoSuchEntity"))
    return arn


def _machine(ctx, definition, *, sm_type="EXPRESS", statements=None):
    """Create a state machine; a fresh role takes a few seconds before it may be assumed."""
    sfn = ctx.client("stepfunctions")
    role_arn = _role(ctx, statements)
    deadline = time.monotonic() + 90.0
    while True:
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-behav-sm-"), definition=json.dumps(definition),
                roleArn=role_arn, type=sm_type,
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or time.monotonic() > deadline:
                raise
            time.sleep(5)
    ctx.on_cleanup(_teardown(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                             "StateMachineDoesNotExist"))
    return arn


def _sync(ctx, sm_arn, payload=None):
    """Run an EXPRESS machine synchronously and return the StartSyncExecution response."""
    sfn = ctx.client("stepfunctions")
    return sfn.start_sync_execution(stateMachineArn=sm_arn, input=json.dumps(payload or {}))


_ROLE_PROPAGATION_MARKER = "not authorized to assume the provided role"


def _sync_past_role_propagation(ctx, sm_arn, payload=None, *, propagation_s=120.0):
    """Run fresh sync executions until one does not fail on the just-created role's propagation
    into the first task that actually assumes it."""
    deadline = time.monotonic() + propagation_s
    while True:
        resp = _sync(ctx, sm_arn, payload)
        cause = resp.get("cause") or ""
        if resp["status"] != "FAILED" or _ROLE_PROPAGATION_MARKER not in cause:
            return resp
        if time.monotonic() >= deadline:
            return resp
        time.sleep(3)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """aws-sdk tasks for S3 ListObjectsV2, HeadObject, CopyObject and ListBuckets run and return the
    operation's members; the copy is readable from S3 afterwards.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/supported-services-awssdk.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-sdk-")
    s3.create_bucket(Bucket=bucket) if ctx.region == "us-east-1" else s3.create_bucket(
        Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="a.txt", Body=b"hello")
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key="a.txt"), "NoSuchKey"))
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key="b.txt"), "NoSuchKey"))
    sdk = "arn:aws:states:::aws-sdk:s3:"
    definition = {"StartAt": "List", "States": {
        "List": {"Type": "Task", "Resource": sdk + "listObjectsV2", "Parameters": {"Bucket": bucket},
                 "ResultSelector": {"keys.$": "$.Contents[*].Key"}, "ResultPath": "$.list", "Next": "Head"},
        "Head": {"Type": "Task", "Resource": sdk + "headObject", "Parameters": {"Bucket": bucket, "Key": "a.txt"},
                 "ResultSelector": {"len.$": "$.ContentLength"}, "ResultPath": "$.head", "Next": "Copy"},
        "Copy": {"Type": "Task", "Resource": sdk + "copyObject",
                 "Parameters": {"Bucket": bucket, "Key": "b.txt", "CopySource": f"{bucket}/a.txt"},
                 "ResultPath": None, "Next": "Buckets"},
        "Buckets": {"Type": "Task", "Resource": sdk + "listBuckets", "Parameters": {},
                    "ResultSelector": {"names.$": f"$.Buckets[?(@.Name == '{bucket}')].Name"},
                    "ResultPath": "$.buckets", "End": True}}}
    sm_arn = _machine(ctx, definition, statements=[
        {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetObject", "s3:PutObject",
                                       "s3:ListAllMyBuckets"], "Resource": "*"}])
    resp = _sync_past_role_propagation(ctx, sm_arn)
    assert resp["status"] == "SUCCEEDED", (
        f"the S3 aws-sdk tasks must run, got {resp['status']!r} cause={resp.get('cause')!r}"
    )
    out = json.loads(resp["output"])
    assert out["list"] == {"keys": ["a.txt"]}, f"ListObjectsV2 must list a.txt, got {out!r}"
    assert out["head"] == {"len": 5}, f"HeadObject must report 5 bytes, got {out!r}"
    assert out["buckets"] == {"names": [bucket]}, f"ListBuckets must include {bucket!r}, got {out!r}"
    copied = s3.get_object(Bucket=bucket, Key="b.txt")["Body"].read()
    assert copied == b"hello", f"CopyObject must write b.txt with the source bytes, got {copied!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
