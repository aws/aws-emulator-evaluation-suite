"""copy-object-foreign-expected-source-bucket-owner-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-object-foreign-expected-source-bucket-owner-rejected"
GROUP = "bucket-owner-condition"
SERVICES = ["s3"]

# A documentation account id: never the owner of a bucket this check creates.
_FOREIGN_ACCOUNT = "111122223333"
_SOURCE_BODY = b"source object for an owner-conditioned copy\n"


def _code(exc: ClientError) -> str:
    return exc.response["Error"]["Code"]


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return _code(exc), exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _drain_and_drop(s3, bucket: str) -> None:
    """Remove every object version and marker, then the bucket; a failed delete raises."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            entries = page.get("Versions", []) + page.get("DeleteMarkers", [])
            batch = [{"Key": e["Key"], "VersionId": e["VersionId"]} for e in entries]
            if batch:
                res = s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
                if res.get("Errors"):
                    raise AssertionError(f"could not empty {bucket}: {res['Errors']!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if _code(exc) != "NoSuchBucket":
            raise


def _bucket(ctx, s3, prefix: str) -> str:
    name = ctx.unique_name(prefix)
    # us-east-1 is the one region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda n=name: _drain_and_drop(s3, n))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """CopyObject naming a source-bucket owner other than the real one is refused with 403 and
    writes nothing, while the same copy naming the real owner lands the source bytes.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_CopyObject.html
    """
    s3 = ctx.client("s3")
    source = _bucket(ctx, s3, "sim2real-eso-src-")
    target = _bucket(ctx, s3, "sim2real-eso-dst-")
    s3.put_object(Bucket=source, Key="origin.txt", Body=_SOURCE_BODY)
    copy_source = {"Bucket": source, "Key": "origin.txt"}

    # Positive control: the real owner on both sides.
    s3.copy_object(
        Bucket=target, Key="control.txt", CopySource=copy_source,
        ExpectedSourceBucketOwner=ctx.account, ExpectedBucketOwner=ctx.account,
    )
    control = s3.get_object(Bucket=target, Key="control.txt")["Body"].read()
    assert control == _SOURCE_BODY, f"the owner-matched copy read back {control!r}"

    # Break one thing: the expected source owner is another account.
    got = _refusal(lambda: s3.copy_object(
        Bucket=target, Key="refused.txt", CopySource=copy_source,
        ExpectedSourceBucketOwner=_FOREIGN_ACCOUNT, ExpectedBucketOwner=ctx.account,
    ))
    assert got == ("AccessDenied", "Access Denied"), (
        f"a copy expecting a foreign source owner answered {got!r}, not ('AccessDenied', 'Access Denied')"
    )
    absent = _refusal(lambda: s3.head_object(Bucket=target, Key="refused.txt"))
    assert absent[0] == "404", f"the refused copy left something at refused.txt: {absent!r}"
    src = s3.get_object(Bucket=source, Key="origin.txt")["Body"].read()
    assert src == _SOURCE_BODY, f"the refused copy disturbed the source object: {src!r}"

    # Restore: the identical copy with the real source owner succeeds.
    s3.copy_object(
        Bucket=target, Key="refused.txt", CopySource=copy_source,
        ExpectedSourceBucketOwner=ctx.account, ExpectedBucketOwner=ctx.account,
    )
    landed = s3.get_object(Bucket=target, Key="refused.txt")["Body"].read()
    assert landed == _SOURCE_BODY, f"the restored copy read back {landed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
