"""object-legal-hold-read-in-a-missing-bucket-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "object-legal-hold-read-in-a-missing-bucket-rejected"
GROUP = "object-lock"
SERVICES = ["s3"]

_NO_BUCKET = ("NoSuchBucket", "The specified bucket does not exist")
_NO_KEY = ("NoSuchKey", "The specified key does not exist.")


def _refused(fn):
    """(Code, Message) of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused, yet it returned {answer!r}")


def _empty_and_delete(s3, bucket: str) -> None:
    """Release every hold, delete each version, then the bucket; NoSuchBucket means gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for v in page.get("Versions", []):
                s3.put_object_legal_hold(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"],
                                         LegalHold={"Status": "OFF"})
                s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
            for m in page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=m["Key"], VersionId=m["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetObjectLegalHold naming a bucket that does not exist is refused NoSuchBucket, even for a
    key and version that hold a legal hold in a real lock-enabled bucket, and no bucket appears.
    """
    s3 = ctx.client("s3")
    held_bucket = ctx.unique_name("sim2real-lhmb-").lower()
    absent_bucket = ctx.unique_name("sim2real-lhmb-none-").lower()
    key = "records/ledger-2024.csv"

    create = {"Bucket": held_bucket, "ObjectLockEnabledForBucket": True}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=held_bucket: _empty_and_delete(s3, b))

    put = s3.put_object(Bucket=held_bucket, Key=key, Body=b"account,amount\nA-17,42\n",
                        ObjectLockLegalHoldStatus="ON")
    version = put["VersionId"]

    held = s3.get_object_legal_hold(Bucket=held_bucket, Key=key, VersionId=version)
    assert held.get("LegalHold") == {"Status": "ON"}, (
        f"the held version's legal hold read back as {held.get('LegalHold')!r}"
    )

    got = _refused(lambda: s3.get_object_legal_hold(Bucket=absent_bucket, Key=key,
                                                    VersionId=version))
    assert got == _NO_BUCKET, f"a versioned legal-hold read in a missing bucket answered {got!r}"

    got = _refused(lambda: s3.get_object_legal_hold(Bucket=absent_bucket, Key=key))
    assert got == _NO_BUCKET, f"a legal-hold read of the latest version answered {got!r}"

    head = _refused(lambda: s3.head_bucket(Bucket=absent_bucket))
    assert head[0] == "404", f"HeadBucket on the missing bucket answered {head!r}, expected 404"

    got = _refused(lambda: s3.get_object_legal_hold(Bucket=held_bucket, Key="records/absent.csv"))
    assert got == _NO_KEY, f"a legal-hold read of an absent key in the real bucket answered {got!r}"

    again = s3.get_object_legal_hold(Bucket=held_bucket, Key=key, VersionId=version)
    assert again.get("LegalHold") == {"Status": "ON"}, (
        f"after the refusals the held version's legal hold read {again.get('LegalHold')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
