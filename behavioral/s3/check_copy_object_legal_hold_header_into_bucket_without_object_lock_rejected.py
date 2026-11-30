"""copy-object-legal-hold-header-into-bucket-without-object-lock-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-object-legal-hold-header-into-bucket-without-object-lock-rejected"
GROUP = "object-lock"
SERVICES = ["s3"]

_MISSING_LOCK = ("InvalidRequest", "Bucket is missing ObjectLockConfiguration")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming the response."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _new_bucket(ctx, s3, bucket: str, **extra) -> None:
    args = {"Bucket": bucket, **extra}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)


def _drop_bucket(s3, bucket: str) -> None:
    """Lift each legal hold, delete every version and delete marker, then the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for v in page.get("Versions", []):
                if s3.head_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"]).get(
                        "ObjectLockLegalHoldStatus") == "ON":
                    s3.put_object_legal_hold(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"],
                                             LegalHold={"Status": "OFF"})
                s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
            for m in page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=m["Key"], VersionId=m["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """CopyObject asking for a legal hold on its copy is refused when the destination bucket has no
    Object Lock and writes no copy; the copy without the header lands there, and with the header
    into an Object Lock bucket the copy is held while its source is not."""
    s3 = ctx.client("s3")
    plain = ctx.unique_name("sim2real-cplh-")
    _new_bucket(ctx, s3, plain)
    ctx.on_cleanup(lambda: _drop_bucket(s3, plain))

    source_key = "inbox/statement.txt"
    copy_key = "filed/statement.txt"
    body = b"statement for period 14\n"
    s3.put_object(Bucket=plain, Key=source_key, Body=body)
    source = {"Bucket": plain, "Key": source_key}

    got = _refusal(lambda: s3.copy_object(Bucket=plain, Key=copy_key, CopySource=source,
                                          ObjectLockLegalHoldStatus="ON"))
    assert got == _MISSING_LOCK, f"CopyObject with a legal-hold header gave {got!r}, expected {_MISSING_LOCK!r}"
    head = _refusal(lambda: s3.head_object(Bucket=plain, Key=copy_key))
    assert head == ("404", "Not Found"), f"HeadObject on the refused copy's key answered {head!r}, expected ('404', 'Not Found')"

    # Legal neighbour: the same copy without the header lands in the same bucket.
    s3.copy_object(Bucket=plain, Key=copy_key, CopySource=source)
    copied = s3.get_object(Bucket=plain, Key=copy_key)["Body"].read()
    assert copied == body, f"the header-free copy read back {copied!r}, expected {body!r}"

    # Twin: an Object Lock destination accepts the header, and only the copy is held.
    locked = ctx.unique_name("sim2real-cplh-lk-")
    _new_bucket(ctx, s3, locked, ObjectLockEnabledForBucket=True)
    ctx.on_cleanup(lambda: _drop_bucket(s3, locked))
    held = s3.copy_object(Bucket=locked, Key=copy_key, CopySource=source, ObjectLockLegalHoldStatus="ON")
    hold = s3.get_object_legal_hold(Bucket=locked, Key=copy_key, VersionId=held["VersionId"])["LegalHold"]
    assert hold == {"Status": "ON"}, f"GetObjectLegalHold on the held copy returned {hold!r}"
    held_body = s3.get_object(Bucket=locked, Key=copy_key, VersionId=held["VersionId"])["Body"].read()
    assert held_body == body, f"the held copy read back {held_body!r}, expected {body!r}"
    src_head = s3.head_object(Bucket=plain, Key=source_key)
    assert "ObjectLockLegalHoldStatus" not in src_head, (
        f"copying with a hold changed the source's legal hold to {src_head.get('ObjectLockLegalHoldStatus')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
