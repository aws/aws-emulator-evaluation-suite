"""copy-source-if-none-match-tests-the-addressed-version-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-source-if-none-match-tests-the-addressed-version-rejected"
GROUP = "conditional-copy"
SERVICES = ["s3"]

_KEY = "ledger/entry.txt"
_FIRST = b"first revision of the entry\n"
_SECOND = b"second revision, now current\n"
_FAILED = (412, "PreconditionFailed", "At least one of the pre-conditions you specified did not hold")


def _outcome(call):
    """(status, code, message) of ``call``; a success is (200, None, None)."""
    try:
        call()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err.get("Message")
    return 200, None, None


def _empty_and_drop(s3, bucket):
    """Delete every version and marker in ``bucket``, then the bucket; NoSuchBucket means gone."""
    try:
        pages = s3.get_paginator("list_object_versions").paginate(Bucket=bucket)
        for page in pages:
            doomed = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
            ]
            if doomed:
                left = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed}).get("Errors", [])
                if left:
                    raise AssertionError(f"{len(left)} version(s) would not delete: {left[:2]!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _exists(s3, bucket, key):
    try:
        s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "404":
            return False
        raise
    return True


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """CopySourceIfNoneMatch is evaluated against the version CopySource names, not the current
    one: the older version's own ETag refuses the copy 412, the current ETag lets it through.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_CopyObject.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-cpv-")
    config = {"Tags": [{"Key": "sim2real", "Value": CHECK}]}
    if ctx.region != "us-east-1":
        config["LocationConstraint"] = ctx.region
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration=config)
    ctx.on_cleanup(lambda: _empty_and_drop(s3, bucket))
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    first = s3.put_object(Bucket=bucket, Key=_KEY, Body=_FIRST)
    second = s3.put_object(Bucket=bucket, Key=_KEY, Body=_SECOND)
    assert first["ETag"] != second["ETag"], f"two distinct bodies share the ETag {first['ETag']!r}"
    old = {"Bucket": bucket, "Key": _KEY, "VersionId": first["VersionId"]}

    # The current version's ETag differs from the addressed older version's: the copy proceeds.
    copied = s3.copy_object(Bucket=bucket, Key="copies/allowed.txt", CopySource=old,
                            CopySourceIfNoneMatch=second["ETag"])
    assert copied.get("CopySourceVersionId") == first["VersionId"], (
        f"the copy names source version {copied.get('CopySourceVersionId')!r}, not the addressed one"
    )
    body = s3.get_object(Bucket=bucket, Key="copies/allowed.txt")["Body"].read()
    assert body == _FIRST, f"the copy of the older version holds {body!r}, expected {_FIRST!r}"

    # The addressed version's own ETag matches, so the copy is refused and writes nothing.
    got = _outcome(lambda: s3.copy_object(Bucket=bucket, Key="copies/refused.txt", CopySource=old,
                                          CopySourceIfNoneMatch=first["ETag"]))
    assert got == _FAILED, f"copying the older version guarded by its own ETag gave {got!r}"
    assert not _exists(s3, bucket, "copies/refused.txt"), "the refused copy wrote its destination"

    # Without a VersionId the same guard is tested against the current version, which differs.
    s3.copy_object(Bucket=bucket, Key="copies/current.txt", CopySource={"Bucket": bucket, "Key": _KEY},
                   CopySourceIfNoneMatch=first["ETag"])
    body = s3.get_object(Bucket=bucket, Key="copies/current.txt")["Body"].read()
    assert body == _SECOND, f"the unversioned copy holds {body!r}, expected the current {_SECOND!r}"

    # And the current version's own ETag refuses the unversioned copy.
    got = _outcome(lambda: s3.copy_object(Bucket=bucket, Key="copies/refused-current.txt",
                                          CopySource={"Bucket": bucket, "Key": _KEY},
                                          CopySourceIfNoneMatch=second["ETag"]))
    assert got == _FAILED, f"copying the current version guarded by its own ETag gave {got!r}"
    assert not _exists(s3, bucket, "copies/refused-current.txt"), "the refused copy wrote its destination"

    keys = sorted(
        o["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix="copies/")
        for o in page.get("Contents", [])
    )
    assert keys == ["copies/allowed.txt", "copies/current.txt"], f"copies present: {keys!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
