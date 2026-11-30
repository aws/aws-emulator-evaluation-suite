
"""s3-pab-object-ownership-enforced-outranks-block-public-acls-on-put-object."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-pab-object-ownership-enforced-outranks-block-public-acls-on-put-object"
GROUP = "public-access-block-rejected"
SERVICES = ["s3"]

_ACLS_DISABLED_MESSAGE = "The bucket does not allow ACLs"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """On a default bucket, PutObject and CreateMultipartUpload with a public-read ACL are both
    AccessControlListNotSupported, not AccessDenied: BucketOwnerEnforced ownership disables ACLs
    before Block Public Access is even consulted. The positive control (no ACL) succeeds.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-pab-order-")

    code, message = _error(lambda: s3.put_object(Bucket=bucket, Key="a.txt", Body=b"x",
                                                   ACL="public-read"))
    assert (code, message) == ("AccessControlListNotSupported", _ACLS_DISABLED_MESSAGE), (
        f"a public-read PutObject on a BucketOwnerEnforced bucket must be refused for the ownership "
        f"reason first (AccessControlListNotSupported, {_ACLS_DISABLED_MESSAGE!r}); "
        f"got {(code, message)!r}"
    )
    head = _error_code(lambda: s3.head_object(Bucket=bucket, Key="a.txt"))
    assert head == "404", f"the refused PutObject must have stored nothing; HeadObject gave {head!r}"

    mpu_code, mpu_message = _error(lambda: s3.create_multipart_upload(
        Bucket=bucket, Key="mpu.txt", ACL="public-read"))
    assert (mpu_code, mpu_message) == ("AccessControlListNotSupported", _ACLS_DISABLED_MESSAGE), (
        f"a public-read CreateMultipartUpload on the same bucket must be refused the identical way "
        f"(AccessControlListNotSupported, {_ACLS_DISABLED_MESSAGE!r}); "
        f"got {(mpu_code, mpu_message)!r}"
    )
    assert _open_uploads(s3, bucket, "mpu.txt") == [], (
        f"the refused CreateMultipartUpload must open nothing; "
        f"listed {_open_uploads(s3, bucket, 'mpu.txt')!r}"
    )

    s3.put_object(Bucket=bucket, Key="a.txt", Body=b"x")
    got = s3.get_object(Bucket=bucket, Key="a.txt")["Body"].read()
    assert got == b"x", f"the positive control (no ACL) must store and read back the object; got {got!r}"


def _new_bucket(ctx, s3, prefix: str, **create_kw) -> str:
    """A uniquely-named, tagged bucket whose empty-and-delete teardown is registered immediately."""
    name = ctx.unique_name(prefix)
    params = {"Bucket": name, **create_kw}
    # us-east-1 is the one region where CreateBucket rejects an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Abort open uploads, delete every object VERSION and delete marker, then the bucket."""
    from botocore.exceptions import ClientError

    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads") or []:
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if objs:
            resp = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
            if resp.get("Errors"):
                raise AssertionError(
                    f"could not delete {len(resp['Errors'])} version(s) in {bucket}: "
                    f"{resp['Errors'][:3]!r}"
                )
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _open_uploads(s3, bucket: str, key: str) -> list[str]:
    """UploadIds of the in-progress multipart uploads on exactly ``key``."""
    resp = s3.list_multipart_uploads(Bucket=bucket, Prefix=key)
    return [u["UploadId"] for u in resp.get("Uploads") or [] if u["Key"] == key]


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; raises when the call unexpectedly SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _error_code(fn) -> str:
    """The AWS error code fn() raises; raises when the call unexpectedly SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
