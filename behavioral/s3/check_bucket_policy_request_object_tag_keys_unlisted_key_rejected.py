"""bucket-policy-request-object-tag-keys-unlisted-key-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bucket-policy-request-object-tag-keys-unlisted-key-rejected"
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


def _tagset(s3, bucket: str, key: str) -> dict:
    return {t["Key"]: t["Value"] for t in s3.get_object_tagging(Bucket=bucket, Key=key)["TagSet"]}


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A Deny on s3:PutObject when any s3:RequestObjectTagKeys value is outside an allowed list
    refuses an upload tagged with another key, alone or beside an allowed one, and no object lands;
    an upload tagged only with the allowed key, or untagged, is stored.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/tagging-and-policies.html
    """
    s3 = ctx.client("s3")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller.split(":")[1]
    bucket = ctx.unique_name("sim2real-tagkeys-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _drop_bucket(ctx.client("s3"), bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    policy = {"Version": "2012-10-17", "Statement": [{
        "Sid": "OnlyTeamTagOnUpload", "Effect": "Deny",
        "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "s3:PutObject", "Resource": f"arn:{partition}:s3:::{bucket}/*",
        "Condition": {"ForAnyValue:StringNotEquals": {"s3:RequestObjectTagKeys": ["team"]}}}]}
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))
    ctx.on_cleanup(lambda: ctx.client("s3").delete_bucket_policy(Bucket=bucket))

    # each probe that lands before the Deny is enforced writes its own key, never one asserted below
    attempt = iter(range(1, 1000))
    _until(ctx, lambda: _outcome(lambda: s3.put_object(
        Bucket=bucket, Key=f"probe-{next(attempt)}.txt", Body=b"p", Tagging="secret=1")),
        lambda r: r[0] != "OK", "the tag-key Deny takes effect", streak=3)

    def denied_for(key: str) -> tuple:
        return ("AccessDenied",
                f"User: {caller} is not authorized to perform: s3:PutObject on resource: "
                f'"arn:{partition}:s3:::{bucket}/{key}" with an explicit deny in a resource-based '
                "policy")

    vault = lambda: s3.put_object(Bucket=bucket, Key="vault.txt", Body=b"v1",  # noqa: E731
                                  Tagging="secret=1")
    got = _refusal(vault)
    assert got == denied_for("vault.txt"), (
        f"an upload tagged secret=1: expected {denied_for('vault.txt')!r}, got {got!r}"
    )
    mixed = _refusal(lambda: s3.put_object(Bucket=bucket, Key="mixed.txt", Body=b"m",
                                           Tagging="team=core&secret=1"))
    assert mixed == denied_for("mixed.txt"), (
        f"an upload tagged team=core and secret=1: expected {denied_for('mixed.txt')!r}, got {mixed!r}"
    )
    for key in ("vault.txt", "mixed.txt"):
        gone = _outcome(lambda k=key: s3.head_object(Bucket=bucket, Key=k))
        assert gone == ("404", "Not Found"), f"the refused upload {key!r} must store nothing, got {gone!r}"

    s3.put_object(Bucket=bucket, Key="ledger.txt", Body=b"l1", Tagging="team=core")
    ledger = _tagset(s3, bucket, "ledger.txt")
    assert ledger == {"team": "core"}, (
        f"an upload tagged only team=core must be stored with that tag, got {ledger!r}"
    )
    s3.put_object(Bucket=bucket, Key="plain.txt", Body=b"p1")
    plain = s3.get_object(Bucket=bucket, Key="plain.txt")["Body"].read()
    assert plain == b"p1", f"an untagged upload carries no tag key and must be stored, read {plain!r}"

    s3.delete_bucket_policy(Bucket=bucket)
    _until(ctx, lambda: _outcome(vault), lambda r: r[0] == "OK",
           "the secret-tagged upload after the policy is removed")
    restored = _tagset(s3, bucket, "vault.txt")
    assert restored == {"secret": "1"}, (
        f"with the policy removed vault.txt must carry secret=1, got {restored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
