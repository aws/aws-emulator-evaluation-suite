"""s3-oc-create-bucket-object-writer-public-read-rejected-by-block-public-access."""

from __future__ import annotations

from behavioral_harness import tags


CHECK = "s3-oc-create-bucket-object-writer-public-read-rejected-by-block-public-access"
GROUP = "ownership-create-rejected"
SERVICES = ["s3"]

_WANT_CODE = "InvalidBucketAclWithBlockPublicAccessError"
_WANT_MESSAGE = "Bucket cannot have public ACLs set with BlockPublicAccess enabled"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateBucket ObjectWriter + ACL=public-read is refused by Block Public Access, not by ownership.

    The new bucket's default Block Public Access refuses the grant, so the code is
    InvalidBucketAclWithBlockPublicAccessError, not the ownership code.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-oc-cbbpa-")
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    code, message = _error(lambda: _create(ctx, s3, bucket, ObjectOwnership="ObjectWriter",
                                            ACL="public-read"))
    assert (code, message) == (_WANT_CODE, _WANT_MESSAGE), (
        f"a public ACL with ACLs enabled must be refused by Block Public Access; "
        f"got {(code, message)!r}"
    )
    assert not _bucket_exists(s3, bucket), (
        "the rejected CreateBucket must not have created the bucket at all"
    )
    _create(ctx, s3, bucket, ObjectOwnership="ObjectWriter", ACL="private")
    rules = _rules(s3, bucket)
    assert rules == ["ObjectWriter"], f"positive control: ObjectWriter + private lands; got {rules!r}"


def _create(ctx, s3, bucket: str, **create_kwargs) -> dict:
    """CreateBucket with the region's location constraint; the caller owns the teardown."""
    kwargs = {"Bucket": bucket, **create_kwargs}
    # us-east-1 is the one region where CreateBucketConfiguration must be omitted.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    return s3.create_bucket(**kwargs)


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Abort uploads, delete every version and delete marker, then the bucket.

    A failed delete raises; only NoSuchBucket means the resource is already gone.
    """
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads") or []:
                s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _error(fn) -> tuple:
    """(Code, Message) of the ClientError fn() raises; an unexpected success raises.

    An emulator accepting what real AWS rejects is the strongest signal there is, so success is a
    failure with its own message rather than a falsy sentinel.
    """
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _bucket_exists(s3, bucket: str) -> bool:
    """Whether HeadBucket finds ``bucket``; any other ClientError propagates."""
    from botocore.exceptions import ClientError

    try:
        s3.head_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("404", "NoSuchBucket"):
            return False
        raise
    return True


def _rules(s3, bucket: str, **kwargs) -> list:
    """GetBucketOwnershipControls as the ordered list of ObjectOwnership values it carries."""
    resp = s3.get_bucket_ownership_controls(Bucket=bucket, **kwargs)
    return [r.get("ObjectOwnership") for r in resp["OwnershipControls"]["Rules"]]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
