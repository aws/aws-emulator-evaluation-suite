"""get-object-acl-on-a-missing-bucket-rejected-no-such-bucket."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-object-acl-on-a-missing-bucket-rejected-no-such-bucket"
GROUP = "acls"
SERVICES = ["s3"]

_NO_BUCKET = "The specified bucket does not exist"
_NO_KEY = "The specified key does not exist."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> dict:
    """The Error block ``fn`` raises; a success raises instead, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _until_bucket_gone(s3, bucket: str, key: str) -> dict:
    """GetObjectAcl on ``key`` until the deleted bucket reads as absent, bounded."""
    deadline = time.monotonic() + 60
    while True:
        err = _refusal(lambda: s3.get_object_acl(Bucket=bucket, Key=key))
        if err["Code"] == "NoSuchBucket" or time.monotonic() > deadline:
            return err
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetObjectAcl names a missing bucket with NoSuchBucket, both for a bucket never created and
    for one deleted after it held the object, while a live bucket's missing key is NoSuchKey.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObjectAcl.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/ErrorResponses.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-oacl-")
    never = ctx.unique_name("sim2real-oacl-absent-")
    key = "ledger/entry-0001.txt"

    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    s3.put_object(Bucket=bucket, Key=key, Body=b"entry one")
    ctx.on_cleanup(
        _teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchBucket")
    )

    # Positive control: the live object's ACL names the bucket owner with FULL_CONTROL.
    owner = s3.get_bucket_acl(Bucket=bucket)["Owner"]["ID"]
    assert re.fullmatch(r"[0-9a-f]{64}", owner), (
        f"bucket owner ID is not a 64-hex canonical user ID ({len(owner)} chars)"
    )
    acl = s3.get_object_acl(Bucket=bucket, Key=key)
    assert acl["Owner"]["ID"] == owner, (
        f"object ACL owner ID ({len(acl['Owner'].get('ID', ''))} chars) is not the bucket owner's"
    )
    perms = [(g["Grantee"].get("ID") == owner, g["Permission"]) for g in acl["Grants"]]
    assert perms == [(True, "FULL_CONTROL")], f"object ACL grants were {perms!r}"

    # Legal neighbour: a live bucket with an absent key answers NoSuchKey, not NoSuchBucket.
    err = _refusal(lambda: s3.get_object_acl(Bucket=bucket, Key="ledger/absent.txt"))
    assert (err["Code"], err["Message"]) == ("NoSuchKey", _NO_KEY), (
        f"absent key in a live bucket gave {err!r}"
    )

    # A bucket name that was never created.
    err = _refusal(lambda: s3.get_object_acl(Bucket=never, Key=key))
    assert (err["Code"], err["Message"]) == ("NoSuchBucket", _NO_BUCKET), (
        f"never-created bucket gave {err!r}"
    )
    assert err.get("BucketName") == never, (
        f"the refusal names bucket {err.get('BucketName')!r}, not the requested one"
    )

    # The bucket that held the object, once deleted.
    s3.delete_object(Bucket=bucket, Key=key)
    s3.delete_bucket(Bucket=bucket)
    err = _until_bucket_gone(s3, bucket, key)
    assert (err["Code"], err["Message"]) == ("NoSuchBucket", _NO_BUCKET), (
        f"GetObjectAcl on the deleted bucket gave {err!r}"
    )
    assert err.get("BucketName") == bucket, (
        f"the refusal names bucket {err.get('BucketName')!r}, not the deleted one"
    )
    gone = _refusal(lambda: s3.get_bucket_acl(Bucket=bucket))
    assert (gone["Code"], gone["Message"]) == ("NoSuchBucket", _NO_BUCKET), (
        f"GetBucketAcl on the deleted bucket gave {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
