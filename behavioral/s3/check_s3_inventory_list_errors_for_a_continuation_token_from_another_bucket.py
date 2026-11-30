"""s3-inventory-list-errors-for-a-continuation-token-from-another-bucket."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-inventory-list-errors-for-a-continuation-token-from-another-bucket"
GROUP = "inventory-config-rejected"
SERVICES = ["s3"]

_N = 101
_PAGE = 100
_CROSS_BUCKET_TOKEN_ERROR = ("InternalError", "We encountered an internal error. Please try again.")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A continuation token minted for one bucket's inventory list errors on a different bucket
    instead of being treated as that bucket's own first page or resolved against its contents.
    """
    s3 = ctx.client("s3")

    dest = _new_bucket(ctx, s3, "sim2real-scn-inv-dst-")
    src = _new_bucket(ctx, s3, "sim2real-scn-inv-src-")
    other = _new_bucket(ctx, s3, "sim2real-scn-inv-oth-")
    dest_arn = f"arn:aws:s3:::{dest}"

    for i in range(_N):
        s3.put_bucket_inventory_configuration(
            Bucket=src, Id=f"cfg{i:04d}",
            InventoryConfiguration={
                "Id": f"cfg{i:04d}",
                "IsEnabled": True,
                "IncludedObjectVersions": "Current",
                "Schedule": {"Frequency": "Daily"},
                "Destination": {"S3BucketDestination": {"Bucket": dest_arn, "Format": "CSV"}},
            },
        )
    s3.put_bucket_inventory_configuration(
        Bucket=other, Id="own",
        InventoryConfiguration={
            "Id": "own",
            "IsEnabled": True,
            "IncludedObjectVersions": "Current",
            "Schedule": {"Frequency": "Daily"},
            "Destination": {"S3BucketDestination": {"Bucket": dest_arn, "Format": "CSV"}},
        },
    )

    page1 = s3.list_bucket_inventory_configurations(Bucket=src)
    token = page1.get("NextContinuationToken")
    assert isinstance(token, str) and token, (
        f"setup needs a truncated first page to take a real token from; the page reported "
        f"IsTruncated={page1.get('IsTruncated')!r} and NextContinuationToken={token!r}"
    )

    # Break exactly one thing: replay src's real token against a bucket that never issued it.
    code, message = _error(
        lambda: s3.list_bucket_inventory_configurations(Bucket=other, ContinuationToken=token))
    assert (code, message) == _CROSS_BUCKET_TOKEN_ERROR, (
        f"a token real S3 minted for another bucket must error {_CROSS_BUCKET_TOKEN_ERROR!r}, not "
        f"be silently treated as {other!r}'s own first page or resolved against its contents; got "
        f"{(code, message)!r}. An emulator that validates only the token's shape, ignoring which "
        f"bucket minted it, turns this into either a clean 200 or a MalformedContinuationToken "
        f"that real S3 does not give here"
    )

    # Positive control, in this file: the same token still resolves the remainder on the bucket
    # it was actually issued for, so the rejection above is about the bucket, not the token itself.
    page2 = s3.list_bucket_inventory_configurations(Bucket=src, ContinuationToken=token)
    ids2 = [c["Id"] for c in page2.get("InventoryConfigurationList") or []]
    assert len(ids2) == _N - _PAGE, (
        f"the token must still resolve the remaining {_N - _PAGE} configurations on its own "
        f"bucket; it returned {len(ids2)}: {ids2!r}"
    )


def _error(fn) -> tuple[str, str]:
    """(code, message) of the AWS error fn() raises; raises when the call SUCCEEDS.

    An emulator accepting input real AWS rejects is the strongest signal available, and a falsy
    sentinel would turn that into what reads like a naming difference.
    """
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _new_bucket(ctx, s3, prefix: str) -> str:
    """A uniquely-named, tagged bucket whose empty-and-delete teardown is registered immediately."""
    name = ctx.unique_name(prefix)
    params = {"Bucket": name}
    # us-east-1 is the one region whose CreateBucket rejects a LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": "true"}]})
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; anything but NoSuchBucket raises.

    Inventory configurations are bucket sub-resources and go with the bucket.
    """
    from botocore.exceptions import ClientError

    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} version(s) in {bucket}: {failed[:3]}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
