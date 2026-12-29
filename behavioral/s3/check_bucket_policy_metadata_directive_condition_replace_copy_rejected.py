"""bucket-policy-metadata-directive-condition-replace-copy-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bucket-policy-metadata-directive-condition-replace-copy-rejected"
GROUP = "bucket-policy-conditions"
SERVICES = ["s3"]

#: Upper bound on how long a new or removed bucket policy may take to be enforced, in seconds.
_ENFORCE_S = 90.0
#: At most this many calls per wait; a policy is enforced within a few of them.
_MAX_PROBES = 25


def _outcome(fn) -> tuple:
    """('OK', result) when fn() succeeds, else (error code, error message)."""
    try:
        return "OK", fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError fn() raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _until(ctx, probe, done, what: str, *, streak: int = 1):
    """Call probe() every 2 s until done(result) holds ``streak`` times in a row, within
    _ENFORCE_S, _MAX_PROBES calls and the check's time left.
    """
    left = ctx.time_left()
    cap = _ENFORCE_S if left is None else max(5.0, min(_ENFORCE_S, left - 60.0))
    deadline = time.monotonic() + cap
    held = 0
    for _ in range(_MAX_PROBES):
        result = probe()
        held = held + 1 if done(result) else 0
        if held >= streak:
            return result
        if time.monotonic() > deadline:
            break
        time.sleep(2.0)
    raise AssertionError(f"{what}: not reached within {cap:.0f}s or {_MAX_PROBES} calls, "
                         f"last result {result!r}")


def _drop_bucket(s3, bucket: str) -> None:
    """Remove the policy and every object, then the bucket; only NoSuchBucket counts as gone."""
    try:
        s3.delete_bucket_policy(Bucket=bucket)
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents") or []]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A Deny on s3:PutObject keyed on s3:x-amz-metadata-directive refuses a copy that replaces
    metadata and writes no destination, while a copy that keeps the source metadata is stored.

    Reference: https://docs.aws.amazon.com/service-authorization/latest/reference/list_s3.html
    """
    s3 = ctx.client("s3")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller.split(":")[1]
    bucket = ctx.unique_name("sim2real-mdir-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _drop_bucket(ctx.client("s3"), bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="origin.txt", Body=b"source-bytes",
                  ContentType="text/plain", Metadata={"stage": "draft"})
    source = {"Bucket": bucket, "Key": "origin.txt"}

    policy = {"Version": "2012-10-17", "Statement": [{
        "Sid": "CopiesKeepSourceMetadata", "Effect": "Deny",
        "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "s3:PutObject", "Resource": f"arn:{partition}:s3:::{bucket}/*",
        "Condition": {"StringEquals": {"s3:x-amz-metadata-directive": "REPLACE"}}}]}
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))
    ctx.on_cleanup(lambda: ctx.client("s3").delete_bucket_policy(Bucket=bucket))

    def replace_copy(key: str):
        return s3.copy_object(Bucket=bucket, Key=key, CopySource=source,
                              MetadataDirective="REPLACE", ContentType="text/plain",
                              Metadata={"stage": "final"})

    # each probe that lands before the Deny is enforced writes its own key, never one asserted below
    attempt = iter(range(1, 1000))
    _until(ctx, lambda: _outcome(lambda: replace_copy(f"probe-{next(attempt)}.txt")),
           lambda r: r[0] != "OK", "the metadata-directive Deny takes effect", streak=3)

    want = ("AccessDenied",
            f"User: {caller} is not authorized to perform: s3:PutObject on resource: "
            f'"arn:{partition}:s3:::{bucket}/final.txt" with an explicit deny in a '
            "resource-based policy")
    got = _refusal(lambda: replace_copy("final.txt"))
    assert got == want, f"a REPLACE copy under the Deny: expected {want!r}, got {got!r}"
    gone = _outcome(lambda: s3.head_object(Bucket=bucket, Key="final.txt"))
    assert gone == ("404", "Not Found"), f"the refused copy must write no destination, got {gone!r}"

    s3.copy_object(Bucket=bucket, Key="kept.txt", CopySource=source, MetadataDirective="COPY")
    kept = s3.get_object(Bucket=bucket, Key="kept.txt")
    kept_view = (kept["Body"].read(), kept.get("Metadata"))
    assert kept_view == (b"source-bytes", {"stage": "draft"}), (
        f"a COPY directive copy is outside the condition and must carry the source bytes and "
        f"metadata, read {kept_view!r}"
    )

    s3.delete_bucket_policy(Bucket=bucket)
    _until(ctx, lambda: _outcome(lambda: replace_copy("final.txt")), lambda r: r[0] == "OK",
           "the REPLACE copy after the policy is removed")
    final = s3.head_object(Bucket=bucket, Key="final.txt").get("Metadata")
    assert final == {"stage": "final"}, (
        f"with the policy removed the REPLACE copy must carry the new metadata, read {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
