"""block-public-acls-rejects-a-public-read-create-multipart-upload."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "block-public-acls-rejects-a-public-read-create-multipart-upload"
GROUP = "estate-configuration"
SERVICES = ["s3"]

#: BlockPublicAcls off, the other three protections on.
_MIXED_PAB = {"BlockPublicAcls": False, "IgnorePublicAcls": True,
              "BlockPublicPolicy": True, "RestrictPublicBuckets": True}


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Under the default BlockPublicAcls, CreateMultipartUpload with a public-read ACL is AccessDenied
    and opens no upload; with only BlockPublicAcls cleared the identical call opens one.
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-pab-mpu-", ObjectOwnership="ObjectWriter")
    key = "public.csv"

    # Positive control: the same request shape with a private canned ACL is accepted.
    private = s3.create_multipart_upload(Bucket=bucket, Key="private.csv", ACL="private")
    s3.abort_multipart_upload(Bucket=bucket, Key="private.csv", UploadId=private["UploadId"])

    err = _error(lambda: s3.create_multipart_upload(Bucket=bucket, Key=key, ACL="public-read"))
    want = ("AccessDenied", 403, (
        "public ACLs are prevented by the BlockPublicAcls setting in S3 Block Public Access."
    ))
    assert err == want, f"a public-read CreateMultipartUpload under BlockPublicAcls: want {want!r}, got {err!r}"
    assert _open_uploads(s3, bucket, key) == [], (
        f"the refused CreateMultipartUpload must open nothing; listed {_open_uploads(s3, bucket, key)!r}"
    )

    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=dict(_MIXED_PAB))
    got_pab = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
    assert got_pab == _MIXED_PAB, f"the mixed configuration read back as {got_pab!r}"
    upload = s3.create_multipart_upload(Bucket=bucket, Key=key, ACL="public-read")["UploadId"]
    assert _open_uploads(s3, bucket, key) == [upload], (
        f"with BlockPublicAcls cleared the identical call must open exactly that upload; listed "
        f"{_open_uploads(s3, bucket, key)!r}"
    )
    s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload)


def _open_uploads(s3, bucket: str, key: str) -> list[str]:
    """UploadIds of the in-progress multipart uploads on exactly ``key``."""
    resp = s3.list_multipart_uploads(Bucket=bucket, Prefix=key)
    return [u["UploadId"] for u in resp.get("Uploads") or [] if u["Key"] == key]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _new_bucket(ctx, s3, prefix: str, **extra) -> str:
    """A fresh bucket under ctx.unique_name whose teardown is registered right after the create."""
    name = ctx.unique_name(prefix)
    kwargs = {"Bucket": name, **extra}
    # us-east-1 is S3's region-pinned default: CreateBucket rejects an explicit LocationConstraint there.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, name), "NoSuchBucket"))
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Abort open uploads, delete every version and delete marker, then the bucket; a failure raises."""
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
    s3.delete_bucket(Bucket=bucket)


def _error(fn) -> tuple:
    """(Code, HTTP status, Message) of the ClientError fn() raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Message")
    raise AssertionError(f"the call succeeded where AWS refuses it: {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
