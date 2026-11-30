"""s3-oc-put-unknown-object-ownership-rejected-malformed-xml."""

from __future__ import annotations

from behavioral_harness import tags


CHECK = "s3-oc-put-unknown-object-ownership-rejected-malformed-xml"
GROUP = "ownership-controls-rejected"
SERVICES = ["s3"]

#: The exact message real AWS returns for an ObjectOwnership value outside the enum.
_MALFORMED_MSG = (
    "The XML you provided was not well-formed or did not validate against our published schema"
)
#: The exact message real AWS returns when ExpectedBucketOwner names another account.
_ACCESS_DENIED_MSG = "Access Denied"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutBucketOwnershipControls checks the caller's identity before the body: a foreign
    ExpectedBucketOwner is AccessDenied even with a malformed ObjectOwnership value too, and only
    a matching owner lets the malformed value surface as MalformedXML; neither changes the rule.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-oc-enum-", ObjectOwnership="ObjectWriter")
    mine = ctx.account
    foreign = "111122223333"

    code, message = _error(
        lambda: _set_ownership(s3, bucket, "BucketOwnerOnly", ExpectedBucketOwner=foreign)
    )
    assert code == "AccessDenied", (
        f"a foreign ExpectedBucketOwner must win over a malformed ObjectOwnership value; got {code!r}"
    )
    assert message == _ACCESS_DENIED_MSG, f"got {message!r}"
    rules = _rules(s3, bucket)
    assert rules == ["ObjectWriter"], f"the refused put must leave the rule unchanged; got {rules!r}"

    code, message = _error(
        lambda: _set_ownership(s3, bucket, "BucketOwnerOnly", ExpectedBucketOwner=mine)
    )
    assert code == "MalformedXML", (
        f"once the owner matches, a malformed ObjectOwnership value must be MalformedXML; got {code!r}"
    )
    assert message == _MALFORMED_MSG, f"got {message!r}"
    rules = _rules(s3, bucket)
    assert rules == ["ObjectWriter"], (
        f"the malformed-xml put must also leave the rule unchanged; got {rules!r}"
    )

    _set_ownership(s3, bucket, "BucketOwnerPreferred")
    rules = _rules(s3, bucket)
    assert rules == ["BucketOwnerPreferred"], (
        f"positive control: an unguarded valid value lands; got {rules!r}"
    )


# ===== helpers =====

def _new_bucket(ctx, s3, prefix: str, **create_kwargs) -> str:
    """Create a bucket in the account's region and register its teardown immediately."""
    bucket = ctx.unique_name(prefix)
    _create(ctx, s3, bucket, **create_kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    return bucket


def _create(ctx, s3, bucket: str, **create_kwargs) -> dict:
    """CreateBucket with the region's location constraint; the caller owns the teardown."""
    kwargs = {"Bucket": bucket, **create_kwargs}
    # us-east-1 is the one region where CreateBucketConfiguration must be omitted.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    return s3.create_bucket(**kwargs)


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Abort uploads, delete every version and delete marker, then the bucket; raise on any
    failure but NoSuchBucket."""
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads") or []:
                s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    try:
        s3.delete_bucket(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


def _error(fn) -> tuple:
    """(code, message) of the AWS error fn() raises; raises AssertionError on SUCCESS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error to read")


def _rules(s3, bucket: str, **kwargs) -> list:
    """GetBucketOwnershipControls as the ordered list of ObjectOwnership values it carries."""
    resp = s3.get_bucket_ownership_controls(Bucket=bucket, **kwargs)
    return [r.get("ObjectOwnership") for r in resp["OwnershipControls"]["Rules"]]


def _set_ownership(s3, bucket: str, value: str, **kwargs) -> dict:
    """PutBucketOwnershipControls with the one-rule document every valid write carries."""
    return s3.put_bucket_ownership_controls(
        Bucket=bucket, OwnershipControls={"Rules": [{"ObjectOwnership": value}]}, **kwargs)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
