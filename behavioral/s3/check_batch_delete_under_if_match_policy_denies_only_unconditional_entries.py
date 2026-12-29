"""batch-delete-under-if-match-policy-denies-only-unconditional-entries."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-delete-under-if-match-policy-denies-only-unconditional-entries"
GROUP = "conditional"
SERVICES = ["s3"]

def _guarded(undo, *gone_codes: str):
    """A teardown that tolerates only ``gone_codes`` and raises on every other failure."""

    def _do() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _do


def _drain_bucket(s3, bucket: str) -> None:
    """Remove every object with its listed ETag, which the if-match policy admits, then the bucket."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            entries = [{"Key": o["Key"], "ETag": o["ETag"]} for o in page.get("Contents", [])]
            if entries:
                left = s3.delete_objects(Bucket=bucket, Delete={"Objects": entries}).get("Errors")
                if left:
                    raise AssertionError(f"objects not removed from the bucket: {left!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _head_status(s3, bucket: str, key: str):
    """The object's ETag when HeadObject finds it, else the HTTP status of the refusal."""
    try:
        return s3.head_object(Bucket=bucket, Key=key)["ETag"]
    except ClientError as exc:
        return exc.response["ResponseMetadata"]["HTTPStatusCode"]


def _denial(caller: str, partition: str, bucket: str, key: str) -> str:
    """The explicit-deny message S3 gives ``caller`` for an unconditional delete of ``key``."""
    return (
        f"User: {caller} is not authorized to perform: s3:DeleteObject on resource: "
        f'"arn:{partition}:s3:::{bucket}/{key}" with an explicit deny in a resource-based policy'
    )


def _wait_for_deny(ctx, s3, bucket: str, caller: str, partition: str) -> None:
    """Until the new policy is enforced, an unconditional delete of a scratch key still lands."""
    probe = "scratch/probe.txt"
    for attempt in range(10):
        s3.put_object(Bucket=bucket, Key=probe, Body=b"probe")
        try:
            s3.delete_object(Bucket=bucket, Key=probe)
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
            want = ("AccessDenied", _denial(caller, partition, bucket, probe))
            assert got == want, f"unconditional DeleteObject refused with {got!r}, not {want!r}"
            return
        if (ctx.time_left() or 900.0) < 60:
            break
        time.sleep(min(2.0 * (attempt + 1), 8.0))
    raise AssertionError("an unconditional DeleteObject still succeeded after the deny policy")


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Under a bucket policy denying DeleteObject without if-match, one DeleteObjects call refuses
    only its entries that carry no ETag (AccessDenied per key) and deletes the ETag and * entries.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-delete-enforce.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-deletes.html
    """
    s3 = ctx.client("s3")
    ident = ctx.client("sts").get_caller_identity()
    assert ident["Account"] == ctx.account, f"GetCallerIdentity Account is {ident['Account']!r}"
    caller = ident["Arn"]
    shape = re.fullmatch(
        rf"arn:(aws(?:-[a-z]+)*):(?:iam|sts)::{re.escape(ctx.account)}:"
        r"(?:user|role|assumed-role|root)(?:/.+)?",
        caller,
    )
    assert shape, f"GetCallerIdentity Arn has an unexpected shape: {caller!r}"
    partition = shape.group(1)
    bucket = ctx.unique_name("sim2real-ifmatch-batch-").lower()
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket refuses a LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _drain_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    bodies = {"plain.txt": b"no condition", "tagged.txt": b"exact etag", "any.txt": b"star etag"}
    etags = {k: s3.put_object(Bucket=bucket, Key=k, Body=v)["ETag"] for k, v in bodies.items()}

    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "RefuseDeletesWithoutIfMatch",
            "Effect": "Deny",
            "Principal": {"AWS": ctx.account},
            "Action": "s3:DeleteObject",
            "Resource": f"arn:{partition}:s3:::{bucket}/*",
            "Condition": {"Null": {"s3:if-match": "true"}},
        }],
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))
    ctx.on_cleanup(_guarded(lambda b=bucket: s3.delete_bucket_policy(Bucket=b), "NoSuchBucket"))
    _wait_for_deny(ctx, s3, bucket, caller, partition)

    resp = s3.delete_objects(Bucket=bucket, Delete={"Objects": [
        {"Key": "plain.txt"},
        {"Key": "tagged.txt", "ETag": etags["tagged.txt"]},
        {"Key": "any.txt", "ETag": "*"},
    ]})
    deleted = sorted(d["Key"] for d in resp.get("Deleted", []))
    assert deleted == ["any.txt", "tagged.txt"], f"Deleted holds {deleted!r}"
    errors = [{"Key": e.get("Key"), "Code": e.get("Code"), "Message": e.get("Message")}
              for e in resp.get("Errors", [])]
    denial = _denial(caller, partition, bucket, "plain.txt")
    want_errors = [{"Key": "plain.txt", "Code": "AccessDenied", "Message": denial}]
    assert errors == want_errors, f"Errors holds {errors!r}, expected {want_errors!r}"

    after = {k: _head_status(s3, bucket, k) for k in bodies}
    want = {"plain.txt": etags["plain.txt"], "tagged.txt": 404, "any.txt": 404}
    assert after == want, f"HeadObject after the batch: {after!r}, expected {want!r}"

    # With the policy removed, the identical unconditional entry is deleted.
    s3.delete_bucket_policy(Bucket=bucket)
    outcome = None
    for attempt in range(10):
        retry = s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": "plain.txt"}]})
        outcome = (sorted(d["Key"] for d in retry.get("Deleted", [])),
                   [e.get("Code") for e in retry.get("Errors", [])])
        if outcome[0] or outcome[1] != ["AccessDenied"] or (ctx.time_left() or 900.0) < 60:
            break
        time.sleep(min(2.0 * (attempt + 1), 8.0))
    assert outcome == (["plain.txt"], []), f"unconditional delete after the policy: {outcome!r}"
    gone = _head_status(s3, bucket, "plain.txt")
    assert gone == 404, f"plain.txt after its delete: HeadObject answered {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
