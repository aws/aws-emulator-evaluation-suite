"""copy-object-foreign-expected-source-owner-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-object-foreign-expected-source-owner-rejected"
GROUP = "copy"
SERVICES = ["s3"]

_ORIGINAL = b"source bytes guarded by an owner assertion\n"


def _refusal(fn) -> tuple:
    """(code, message, HTTP status) of the error ``fn`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the call should have been refused but returned {got!r}")


def _guarded(undo, *gone_codes: str):
    """A teardown that tolerates only the resource's own not-found codes."""

    def _go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _go


def _purge(s3, bucket: str) -> None:
    """Delete every version and marker, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _keys(s3, bucket: str) -> list[str]:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
    return sorted(o["Key"] for page in pages for o in page.get("Contents", []))


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """CopyObject naming an ExpectedSourceBucketOwner other than the source bucket's owner is
    refused with 403 AccessDenied and writes no copy; naming the real owner copies the bytes.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-cpowner-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_guarded(lambda: _purge(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_object(Bucket=bucket, Key="origin.bin", Body=_ORIGINAL)
    source = {"Bucket": bucket, "Key": "origin.bin"}
    stranger = "111122223333"  # the documentation placeholder account

    refused = _refusal(
        lambda: s3.copy_object(
            Bucket=bucket, Key="mirror.bin", CopySource=source, ExpectedSourceBucketOwner=stranger
        )
    )
    assert refused == ("AccessDenied", "Access Denied", 403), (
        f"a copy expecting another account to own the source answered {refused!r}, "
        "expected ('AccessDenied', 'Access Denied', 403)"
    )
    missing = _refusal(lambda: s3.head_object(Bucket=bucket, Key="mirror.bin"))
    assert missing == ("404", "Not Found", 404), (
        f"after the refused copy the destination key answered {missing!r}, expected a 404"
    )
    assert _keys(s3, bucket) == ["origin.bin"], f"the bucket lists {_keys(s3, bucket)!r} after the refusal"

    s3.copy_object(
        Bucket=bucket, Key="mirror.bin", CopySource=source, ExpectedSourceBucketOwner=ctx.account
    )
    copied = s3.get_object(Bucket=bucket, Key="mirror.bin")["Body"].read()
    assert copied == _ORIGINAL, f"the copy naming the true owner holds {copied!r}, expected {_ORIGINAL!r}"
    listed = _keys(s3, bucket)
    assert listed == ["mirror.bin", "origin.bin"], f"the bucket lists {listed!r} after the allowed copy"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
