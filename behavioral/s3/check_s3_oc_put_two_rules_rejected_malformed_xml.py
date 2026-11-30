"""s3-oc-put-two-rules-rejected-malformed-xml."""

from __future__ import annotations

from behavioral_harness import tags


CHECK = "s3-oc-put-two-rules-rejected-malformed-xml"
GROUP = "ownership-controls-rejected"
SERVICES = ["s3"]

#: The exact message real AWS returns for a Rules list with more than one entry.
_MALFORMED_MSG = (
    "The XML you provided was not well-formed or did not validate against our published schema"
)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An OwnershipControls document with two rules is MalformedXML, whether the values differ or
    repeat: Rules is modeled as an unbounded list, but the service accepts exactly one, and the
    refused put must leave the single existing rule unchanged.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-oc-two-", ObjectOwnership="BucketOwnerPreferred")
    docs = {
        "distinct": [{"ObjectOwnership": "ObjectWriter"}, {"ObjectOwnership": "BucketOwnerEnforced"}],
        "repeated": [{"ObjectOwnership": "ObjectWriter"}, {"ObjectOwnership": "ObjectWriter"}],
    }
    results = {name: _error(lambda r=rules: s3.put_bucket_ownership_controls(
        Bucket=bucket, OwnershipControls={"Rules": r})) for name, rules in docs.items()}
    assert results == {
        "distinct": ("MalformedXML", _MALFORMED_MSG),
        "repeated": ("MalformedXML", _MALFORMED_MSG),
    }, f"a two-rule OwnershipControls document must be MalformedXML; got {results!r}"
    rules = _rules(s3, bucket)
    assert rules == ["BucketOwnerPreferred"], f"the refused puts must change nothing; got {rules!r}"
    s3.put_bucket_ownership_controls(Bucket=bucket, OwnershipControls={"Rules": docs["repeated"][:1]})
    rules = _rules(s3, bucket)
    assert rules == ["ObjectWriter"], f"positive control: the same rule alone lands; got {rules!r}"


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
    except Exception as exc:  # noqa: BLE001 - re-raised unless already gone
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
