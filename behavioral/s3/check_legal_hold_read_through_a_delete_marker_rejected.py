"""legal-hold-read-through-a-delete-marker-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "legal-hold-read-through-a-delete-marker-rejected"
GROUP = "object-lock"
SERVICES = ["s3"]

_KEY = "records/contract.txt"


def _rejection(call):
    """(code, message, HTTP status) of the ClientError ``call`` raises; a success fails the check."""
    try:
        got = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the call should have been refused but returned {got!r}")


def _drop_version(s3, bucket: str, version: str, *, held: bool) -> None:
    """Delete one version (releasing its legal hold first when it carries one)."""
    try:
        if held:
            s3.put_object_legal_hold(Bucket=bucket, Key=_KEY, VersionId=version,
                                     LegalHold={"Status": "OFF"})
        s3.delete_object(Bucket=bucket, Key=_KEY, VersionId=version)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchBucket", "NoSuchKey", "NoSuchVersion"):
            raise


def _drop_bucket(s3, bucket: str) -> None:
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """With a delete marker as its current version, a key's versionless legal-hold read is refused,
    while the held version underneath still reads ON by id and again once the marker is removed.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/DeleteMarker.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lhdm-")
    spec = {"Bucket": bucket, "ObjectLockEnabledForBucket": True}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    put = s3.put_object(Bucket=bucket, Key=_KEY, Body=b"signed terms\n",
                        ObjectLockLegalHoldStatus="ON")
    held = put["VersionId"]
    ctx.on_cleanup(lambda v=held: _drop_version(s3, bucket, v, held=True))
    control = s3.get_object_legal_hold(Bucket=bucket, Key=_KEY)
    assert control["LegalHold"] == {"Status": "ON"}, (
        f"the held object's versionless legal-hold read gave {control['LegalHold']!r}"
    )

    removed = s3.delete_object(Bucket=bucket, Key=_KEY)
    assert removed.get("DeleteMarker") is True, (
        f"a versionless delete under a legal hold did not add a delete marker: {removed!r}"
    )
    marker = removed["VersionId"]
    ctx.on_cleanup(lambda v=marker: _drop_version(s3, bucket, v, held=False))

    code, message, status = _rejection(
        lambda: s3.get_object_legal_hold(Bucket=bucket, Key=_KEY)
    )
    expected = ("MethodNotAllowed", "The specified method is not allowed against this resource.")
    assert (code, message) == expected, (
        f"the legal-hold read through the delete marker answered {(code, message)!r}"
    )
    assert status == 405, f"the refusal carried HTTP status {status!r}, expected 405"

    by_id = s3.get_object_legal_hold(Bucket=bucket, Key=_KEY, VersionId=held)
    assert by_id["LegalHold"] == {"Status": "ON"}, (
        f"the held version under the marker reads {by_id['LegalHold']!r}, expected Status ON"
    )
    body = s3.get_object(Bucket=bucket, Key=_KEY, VersionId=held)["Body"].read()
    assert body == b"signed terms\n", f"the held version under the marker serves {body!r}"

    s3.delete_object(Bucket=bucket, Key=_KEY, VersionId=marker)
    restored = s3.get_object_legal_hold(Bucket=bucket, Key=_KEY)
    assert restored["LegalHold"] == {"Status": "ON"}, (
        f"with the marker removed the versionless read gave {restored['LegalHold']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
