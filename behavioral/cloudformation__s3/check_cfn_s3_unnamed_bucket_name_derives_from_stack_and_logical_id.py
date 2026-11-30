"""cfn-s3-unnamed-bucket-name-derives-from-stack-and-logical-id."""

from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-s3-unnamed-bucket-name-derives-from-stack-and-logical-id"
GROUP = "stack-functional"
SERVICES = ["cloudformation", "s3"]

_STACK_DEADLINE_S = 600


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An AWS::S3::Bucket declared without BucketName is named <stack>-<logicalid>-<suffix> in
    lowercase, lives in the stack's region and serves objects under that name; deleting the stack
    removes it, so an inventory can map a bucket back to the stack that declared it."""
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    stack = f"Sim2Real-CfnS3Gen-{uuid.uuid4().hex[:12]}"
    body = json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"DataStore": {"Type": "AWS::S3::Bucket"}},
        "Outputs": {"BucketName": {"Value": {"Ref": "DataStore"}}},
    })
    cfn.create_stack(StackName=stack, TemplateBody=body,
                     Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _delete_stack(cfn, stack))
    assert _settle(cfn, stack) == "CREATE_COMPLETE", f"stack {stack} did not create"

    bucket = cfn.describe_stack_resource(StackName=stack, LogicalResourceId="DataStore")[
        "StackResourceDetail"]["PhysicalResourceId"]
    prefix = f"{stack.lower()}-datastore-"
    assert bucket.startswith(prefix) and re.fullmatch(r"[a-z0-9]+", bucket[len(prefix):]), (
        f"the generated bucket name {bucket!r} is not {prefix!r} followed by a lowercase suffix"
    )
    outputs = {o["OutputKey"]: o["OutputValue"]
               for o in cfn.describe_stacks(StackName=stack)["Stacks"][0]["Outputs"]}
    assert outputs["BucketName"] == bucket, (
        f"Ref of DataStore is {outputs['BucketName']!r}, the resource names {bucket!r}"
    )

    location = s3.get_bucket_location(Bucket=bucket)["LocationConstraint"]
    # us-east-1 is the one region whose buckets report a null LocationConstraint.
    want = None if ctx.region == "us-east-1" else ctx.region
    assert location == want, f"the bucket reports LocationConstraint {location!r}, expected {want!r}"
    payload = b"declared-by-stack\n" * 32
    ctx.on_cleanup(lambda: _delete_probe(s3, bucket))  # pops before the stack delete
    s3.put_object(Bucket=bucket, Key="probe.txt", Body=payload)
    got = s3.get_object(Bucket=bucket, Key="probe.txt")["Body"].read()
    assert got == payload, f"read back {len(got)} bytes, wrote {len(payload)}"
    s3.delete_object(Bucket=bucket, Key="probe.txt")

    assert _delete_stack(cfn, stack) == "GONE", f"stack {stack} did not delete"
    # the bucket's own removal can lag the stack's DELETE_COMPLETE by several minutes
    _poll(lambda: _bucket_listed(s3, bucket), lambda listed: not listed, timeout_s=600.0,
          description=f"bucket {bucket} stops listing")
    refused = _error(lambda: s3.list_objects_v2(Bucket=bucket))
    expected = ("NoSuchBucket", "The specified bucket does not exist")
    assert refused == expected, f"ListObjectsV2 on the deleted bucket: expected {expected!r}, got {refused!r}"


def _delete_probe(s3, bucket: str) -> None:
    """Remove the probe object so the stack can delete its bucket; a gone bucket is clean."""
    try:
        s3.delete_object(Bucket=bucket, Key="probe.txt")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _bucket_listed(s3, bucket: str) -> bool:
    """Whether ListObjectsV2 still answers for the bucket; only NoSuchBucket means it is gone."""
    try:
        s3.list_objects_v2(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return False
        raise
    return True


def _error(fn):
    """(code, message) of the refusal; an unexpected success raises."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded; the deleted bucket must be refused")


def _poll(probe, predicate, *, timeout_s, interval_s=3.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


def _status(cfn, stack: str) -> str:
    try:
        return cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return "GONE"
        raise


def _settle(cfn, stack: str) -> str:
    return _poll(lambda: _status(cfn, stack), lambda s: not s.endswith("_IN_PROGRESS"),
                 timeout_s=float(_STACK_DEADLINE_S), interval_s=4.0,
                 description=f"stack {stack} settles")


def _delete_stack(cfn, stack: str) -> str:
    """Delete the stack and wait; raises unless it is gone."""
    if _status(cfn, stack) == "GONE":
        return "GONE"
    cfn.delete_stack(StackName=stack)
    status = _poll(lambda: _status(cfn, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                   timeout_s=float(_STACK_DEADLINE_S), interval_s=5.0,
                   description=f"stack {stack} deleted")
    if status != "GONE":
        raise RuntimeError(f"stack {stack} reached {status}")
    return status


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
