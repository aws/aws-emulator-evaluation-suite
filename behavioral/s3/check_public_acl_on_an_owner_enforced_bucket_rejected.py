"""public-acl-on-an-owner-enforced-bucket-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "public-acl-on-an-owner-enforced-bucket-rejected"
GROUP = "estate-configuration"
SERVICES = ["s3"]

#: BlockPublicAcls off, the other three protections on -- so a rejection below cannot be credited
#: to Block Public Access; the bucket's default BucketOwnerEnforced ownership is the only guard left.
_MIXED_PAB = {"BlockPublicAcls": False, "IgnorePublicAcls": True,
              "BlockPublicPolicy": True, "RestrictPublicBuckets": True}
_ACLS_DISABLED_MESSAGE = "The bucket does not allow ACLs"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "dp:api",
      "plane:data")
def run(ctx) -> None:
    """CopyObject and CreateMultipartUpload on an owner-enforced bucket still refuse ACL=public-read.

    BucketOwnerEnforced disables ACLs on every route, not just PutObject: the refusal is
    AccessControlListNotSupported, nothing is written, and the identical call with no ACL succeeds.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-subdir-")
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=dict(_MIXED_PAB))

    rules = s3.get_bucket_ownership_controls(Bucket=bucket)["OwnershipControls"]["Rules"]
    assert rules == [{"ObjectOwnership": "BucketOwnerEnforced"}], (
        f"a bucket created without OwnershipControls defaults to BucketOwnerEnforced; got {rules!r}"
    )

    src = "source.txt"
    s3.put_object(Bucket=bucket, Key=src, Body=b"source-bytes")

    copy_key = "copied/public.txt"
    code, message = _error(lambda: s3.copy_object(
        Bucket=bucket, Key=copy_key, CopySource={"Bucket": bucket, "Key": src}, ACL="public-read"))
    assert code == "AccessControlListNotSupported", (
        f"CopyObject ACL=public-read on an owner-enforced bucket raised {code!r}, expected "
        f"AccessControlListNotSupported"
    )
    assert message == _ACLS_DISABLED_MESSAGE, f"unexpected CopyObject message {message!r}"
    assert _keys(s3, bucket, copy_key) == [], "the rejected CopyObject must not have written the object"

    s3.copy_object(Bucket=bucket, Key=copy_key, CopySource={"Bucket": bucket, "Key": src})
    assert _keys(s3, bucket, copy_key) == [copy_key], (
        "positive control: the same CopyObject without an ACL must succeed"
    )

    mpu_key = "uploaded/public.bin"
    code, message = _error(
        lambda: s3.create_multipart_upload(Bucket=bucket, Key=mpu_key, ACL="public-read"))
    assert code == "AccessControlListNotSupported", (
        f"CreateMultipartUpload ACL=public-read on an owner-enforced bucket raised {code!r}, "
        f"expected AccessControlListNotSupported"
    )
    assert message == _ACLS_DISABLED_MESSAGE, f"unexpected CreateMultipartUpload message {message!r}"
    assert _open_uploads(s3, bucket, mpu_key) == [], (
        "the rejected CreateMultipartUpload must not have opened an upload"
    )

    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=mpu_key)["UploadId"]
    assert _open_uploads(s3, bucket, mpu_key) == [upload_id], (
        "positive control: the same CreateMultipartUpload without an ACL must open one upload"
    )
    s3.abort_multipart_upload(Bucket=bucket, Key=mpu_key, UploadId=upload_id)


def _new_bucket(ctx, s3, prefix: str) -> str:
    """A fresh bucket under a sim2real name; its teardown is registered before anything is seeded."""
    name = ctx.unique_name(prefix)
    kwargs = {"Bucket": name}
    # us-east-1 is the one region where CreateBucket rejects an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, name), "NoSuchBucket"))
    return name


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


def _error(fn) -> tuple[str, str]:
    """The (Code, Message) of the ClientError fn() raises.

    Raises when the call SUCCEEDS instead of returning a falsy sentinel.
    """
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"the call succeeded where AWS refuses it: {result!r}")


def _keys(s3, bucket: str, prefix: str) -> list[str]:
    """The object keys under ``prefix``, paginated."""
    keys = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        keys.extend(o["Key"] for o in page.get("Contents") or [])
    return keys


def _open_uploads(s3, bucket: str, key: str) -> list[str]:
    """UploadIds of the in-progress multipart uploads on exactly ``key``."""
    resp = s3.list_multipart_uploads(Bucket=bucket, Prefix=key)
    return [u["UploadId"] for u in resp.get("Uploads") or [] if u["Key"] == key]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
