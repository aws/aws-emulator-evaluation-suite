"""delete-objects-prefix-deny-policy-refuses-only-the-denied-keys."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-objects-prefix-deny-policy-refuses-only-the-denied-keys"
GROUP = "partial-batch"
SERVICES = ["s3"]

_GUARDED = "locked/"
_OPEN_WRITTEN = {"free/one.txt": b"first open payload", "free/two.txt": b"second open payload"}
_OPEN_UNWRITTEN = "free/absent.txt"
_GUARDED_WRITTEN = {"locked/three.txt": b"third guarded payload",
                    "locked/four.txt": b"fourth guarded payload"}
_SENTINEL = "locked/sentinel.bin"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_drop(s3, bucket: str) -> None:
    """Delete every object in ``bucket``, raising on any refused key, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            refused = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors", [])
            if refused:
                raise AssertionError(f"emptying the bucket left {len(refused)} key(s): "
                                     f"{sorted((e['Key'], e['Code']) for e in refused)!r}")
    s3.delete_bucket(Bucket=bucket)


def _outcome(resp) -> tuple[set, list]:
    """The deleted keys and the refused entries of one DeleteObjects answer."""
    return {d["Key"] for d in resp.get("Deleted", [])}, resp.get("Errors", [])


def _assert_denied(refused: list, want_keys: set, what: str) -> None:
    """Exactly ``want_keys`` are refused, each AccessDenied for a resource-policy explicit deny."""
    got_keys = {e["Key"] for e in refused}
    assert got_keys == want_keys, f"{what}: Errors named {sorted(got_keys)!r}, expected {sorted(want_keys)!r}"
    for entry in refused:
        key, code, msg = entry["Key"], entry["Code"], entry["Message"]
        assert code == "AccessDenied", f"{what}: refused key {key!r} carried code {code!r}, expected 'AccessDenied'"
        # The message names the caller and the object between these two fixed ends.
        assert msg.startswith("User: "), (
            f"{what}: refused key {key!r} has a {len(msg)}-character message not starting 'User: '"
        )
        assert msg.endswith(" with an explicit deny in a resource-based policy"), (
            f"{what}: refused key {key!r} has a {len(msg)}-character message not ending "
            f"' with an explicit deny in a resource-based policy'"
        )


def _keys(s3, bucket: str) -> set:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
    return {o["Key"] for page in pages for o in page.get("Contents", [])}


def _head_status(s3, bucket: str, key: str) -> str:
    try:
        s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "200"


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A bucket policy denying s3:DeleteObject under one prefix makes a 200 DeleteObjects refuse only
    those keys, each in Errors with AccessDenied, while the other keys are deleted in the same batch.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteObjects.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-delpfx-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_drop(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    for key, body in {**_OPEN_WRITTEN, **_GUARDED_WRITTEN}.items():
        s3.put_object(Bucket=bucket, Key=key, Body=body)

    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "NoDeleteUnderLockedPrefix",
            "Effect": "Deny",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "s3:DeleteObject",
            "Resource": f"arn:aws:s3:::{bucket}/{_GUARDED}*",
        }],
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda b=bucket: s3.delete_bucket_policy(Bucket=b), "NoSuchBucket"))

    # A bucket policy takes effect eventually; a sentinel under the prefix shows when it bites.
    for _ in range(10):
        s3.put_object(Bucket=bucket, Key=_SENTINEL, Body=b"sentinel")
        _, refused = _outcome(s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": _SENTINEL}]}))
        if refused:
            break
        time.sleep(2)
    _assert_denied(refused, {_SENTINEL}, "the sentinel after 10 attempts")

    batch = [*_OPEN_WRITTEN, _OPEN_UNWRITTEN, *_GUARDED_WRITTEN]
    resp = s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": k} for k in batch]})
    status = resp["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"a batch with refused entries must still answer 200, got {status!r}"
    deleted, refused = _outcome(resp)
    want_deleted = {*_OPEN_WRITTEN, _OPEN_UNWRITTEN}
    assert deleted == want_deleted, f"Deleted held {sorted(deleted)!r}, expected {sorted(want_deleted)!r}"
    _assert_denied(refused, set(_GUARDED_WRITTEN), "the mixed batch")

    remaining = _keys(s3, bucket)
    want_remaining = {*_GUARDED_WRITTEN, _SENTINEL}
    assert remaining == want_remaining, (
        f"after the batch the bucket lists {sorted(remaining)!r}, expected {sorted(want_remaining)!r}"
    )
    for key in _OPEN_WRITTEN:
        got = _head_status(s3, bucket, key)
        assert got == "404", f"deleted key {key!r} must read 404, got {got!r}"
    for key, body in _GUARDED_WRITTEN.items():
        got = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
        assert got == body, f"refused key {key!r} must keep its bytes; read {got!r}, wrote {body!r}"

    s3.delete_bucket_policy(Bucket=bucket)
    retry = [{"Key": k} for k in (*_GUARDED_WRITTEN, _SENTINEL)]
    for _ in range(10):
        deleted, refused = _outcome(s3.delete_objects(Bucket=bucket, Delete={"Objects": retry}))
        if not refused:
            break
        time.sleep(2)
    left_refused = sorted((e["Key"], e["Code"]) for e in refused)
    assert not refused, f"with the policy removed the same entries were still refused: {left_refused!r}"
    want_freed = {*_GUARDED_WRITTEN, _SENTINEL}
    assert deleted == want_freed, f"the retried batch deleted {sorted(deleted)!r}, expected {sorted(want_freed)!r}"
    left = _keys(s3, bucket)
    assert left == set(), f"the bucket still lists {sorted(left)!r} after every entry was deleted"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
