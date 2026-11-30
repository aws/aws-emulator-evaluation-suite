"""s3-oc-put-zero-rules-rejected-malformed-xml."""

from __future__ import annotations

from behavioral_harness import tags


CHECK = "s3-oc-put-zero-rules-rejected-malformed-xml"
GROUP = "ownership-controls-rejected"
SERVICES = ["s3"]

#: The exact message real AWS returns with this refusal.
_MALFORMED_XML_MSG = (
    "The XML you provided was not well-formed or did not validate against our "
    "published schema"
)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An OwnershipControls document with an empty Rules list is MalformedXML, not a clear.

    An empty list could plausibly be read as 'clear the controls'; the follow-up read proves the
    rule was neither cleared nor replaced.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-oc-zero-", ObjectOwnership="ObjectWriter")
    code, message = _error(lambda: s3.put_bucket_ownership_controls(
        Bucket=bucket, OwnershipControls={"Rules": []}))
    assert code == "MalformedXML", f"an empty Rules list must be MalformedXML; got {code!r}"
    assert message == _MALFORMED_XML_MSG, (
        f"the MalformedXML refusal must carry the exact message {_MALFORMED_XML_MSG!r}; "
        f"got {message!r}"
    )
    rules = _rules(s3, bucket)
    assert rules == ["ObjectWriter"], (
        f"the refused empty document must not clear the controls; GetBucketOwnershipControls "
        f"reports {rules!r}"
    )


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
    """Abort uploads, delete every version and delete marker, then the bucket; a failed delete raises."""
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
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _error(fn) -> tuple[str, str]:
    """(code, message) of the AWS error fn() raises; raises AssertionError on SUCCESS.

    An emulator accepting what real AWS rejects is the strongest signal there is, so success is a
    failure with its own message rather than a falsy sentinel.
    """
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
