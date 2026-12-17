"""delete-objects-policy-denied-key-reported-in-errors-beside-deleted-keys."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-objects-policy-denied-key-reported-in-errors-beside-deleted-keys"
GROUP = "multi-object-delete"
SERVICES = ["s3"]

_GUARDED = "guarded/"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _head_code(s3, bucket: str, key: str) -> str:
    """'present' when HeadObject finds ``key``, else the HTTP status it answered."""
    try:
        s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        return str(exc.response["ResponseMetadata"]["HTTPStatusCode"])
    return "present"


def _neutral(message: str, bucket: str, account: str) -> str:
    """The message with its calling principal (an ARN in ``account``) and ``bucket`` as placeholders."""
    head, sep, tail = message.partition(" is not authorized")
    if head.startswith("User: arn:") and f":{account}:" in head:
        head = "User: <principal>"
    return (head + sep + tail).replace(f"arn:aws:s3:::{bucket}/", "arn:aws:s3:::<bucket>/")


def _batch(s3, bucket: str, account: str, keys: list[str], *, quiet: bool) -> tuple[list, list]:
    """(Deleted keys, Errors as (Key, Code, neutral Message)) of one DeleteObjects request."""
    delete = {"Objects": [{"Key": k} for k in keys]}
    if quiet:
        delete["Quiet"] = True
    resp = s3.delete_objects(Bucket=bucket, Delete=delete)
    deleted = sorted(d["Key"] for d in resp.get("Deleted", []))
    errors = sorted((e["Key"], e["Code"], _neutral(e["Message"], bucket, account))
                    for e in resp.get("Errors", []))
    return deleted, errors


def _wait_denied(s3, bucket: str, account: str) -> None:
    """Bounded wait until the deny statement refuses a throwaway key under the guarded prefix."""
    probe = f"{_GUARDED}probe.txt"
    for attempt in range(10):
        s3.put_object(Bucket=bucket, Key=probe, Body=b"probe")
        _, errors = _batch(s3, bucket, account, [probe], quiet=True)
        if errors:
            return
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError("the bucket policy deny on the guarded prefix never took effect")


def _wait_allowed(s3, bucket: str, account: str, key: str) -> tuple[list, list]:
    """Bounded retry of a verbose delete of ``key`` until the removed deny no longer refuses it."""
    for attempt in range(10):
        deleted, errors = _batch(s3, bucket, account, [key], quiet=False)
        if not errors:
            return deleted, errors
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"{key!r} was still refused after the bucket policy was removed: {errors!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A key a bucket policy denies comes back in Errors as AccessDenied while the other keys,
    a missing one included, come back Deleted; quiet mode returns only the error entry.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteObjects.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mdel-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    kept = f"{_GUARDED}ledger.txt"
    first, second, missing = "open/first.txt", "open/second.txt", "open/never-written.txt"
    for key in (kept, first, second, f"{_GUARDED}probe.txt"):
        s3.put_object(Bucket=bucket, Key=key, Body=f"body of {key}".encode())
        ctx.on_cleanup(_teardown(lambda k=key: s3.delete_object(Bucket=bucket, Key=k), "NoSuchKey"))

    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "KeepGuardedPrefix",
            "Effect": "Deny",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "s3:DeleteObject",
            "Resource": f"arn:aws:s3:::{bucket}/{_GUARDED}*",
        }],
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket_policy(Bucket=bucket), "NoSuchBucket"))
    _wait_denied(s3, bucket, ctx.account)

    refusal = (kept, "AccessDenied",
               'User: <principal> is not authorized to perform: s3:DeleteObject on resource: '
               '"arn:aws:s3:::<bucket>/guarded/ledger.txt" with an explicit deny in a resource-based policy')

    deleted, errors = _batch(s3, bucket, ctx.account, [first, missing, kept], quiet=False)
    assert deleted == sorted([first, missing]), (
        f"verbose mode must report the live key and the never-written key as Deleted, got {deleted!r}"
    )
    assert errors == [refusal], (
        f"the denied key must be the one Errors entry, an explicit-deny AccessDenied; got {errors!r}"
    )
    assert _head_code(s3, bucket, kept) == "present", "the refused key must still exist"
    assert _head_code(s3, bucket, first) == "404", "the key reported Deleted must be gone"

    deleted, errors = _batch(s3, bucket, ctx.account, [second, kept], quiet=True)
    assert deleted == [], f"quiet mode must not list successful deletes, got {deleted!r}"
    assert errors == [refusal], (
        f"quiet mode must still return the denied key's error entry; got {errors!r}"
    )
    assert _head_code(s3, bucket, second) == "404", (
        "the key quiet mode deleted without reporting must be gone"
    )
    assert _head_code(s3, bucket, kept) == "present", "the key refused in quiet mode must still exist"

    s3.delete_bucket_policy(Bucket=bucket)
    deleted, errors = _wait_allowed(s3, bucket, ctx.account, kept)
    assert deleted == [kept], f"with the deny removed the same key must be Deleted, got {deleted!r}"
    assert _head_code(s3, bucket, kept) == "404", "the key deleted after the restore must be gone"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
