"""s3-inventory-get-rejected-for-an-unknown-configuration-id."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-inventory-get-rejected-for-an-unknown-configuration-id"
GROUP = "inventory-config-rejected"
SERVICES = ["s3"]

_MISSING = ("NoSuchConfiguration", "The specified configuration does not exist.")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Reading an inventory configuration id that was never written is NoSuchConfiguration (404),
    not a 200 carrying an empty or default-filled document, with the effect absent (no listing
    entry) and a positive control proving the same operation resolves an id that does exist.
    """
    s3 = ctx.client("s3")

    dest = _new_bucket(ctx, s3, "sim2real-scn-inv-dst-")
    src = _new_bucket(ctx, s3, "sim2real-scn-inv-src-")

    s3.put_bucket_inventory_configuration(
        Bucket=src, Id="Real",
        InventoryConfiguration={
            "Id": "Real",
            "IsEnabled": True,
            "IncludedObjectVersions": "Current",
            "Schedule": {"Frequency": "Daily"},
            "Filter": {"Prefix": "inventory-data"},
            "Destination": {"S3BucketDestination": {
                "Bucket": f"arn:aws:s3:::{dest}", "Format": "CSV"}},
        },
    )

    got = _error(
        lambda: s3.get_bucket_inventory_configuration(Bucket=src, Id="NeverWritten"))
    assert got == _MISSING, (
        f"reading an inventory configuration id that does not exist must raise {_MISSING!r}; got "
        f"{got!r}. A 200 with an empty document is the over-permissive shape that makes every "
        f"caller believe a configuration is in place"
    )

    ids = _configuration_ids(s3, src)
    assert ids == ["Real"], (
        f"the effect must be absent: the failed read must not have created anything, so the bucket "
        f"should still list exactly ['Real']; it lists {ids!r}"
    )

    control = s3.get_bucket_inventory_configuration(
        Bucket=src, Id="Real")["InventoryConfiguration"]
    assert control["Filter"] == {"Prefix": "inventory-data"}, (
        f"the positive control must resolve the configuration that does exist, with its filter "
        f"intact; got {control!r} — without it the rejection above is satisfied by an emulator whose "
        f"GetBucketInventoryConfiguration never succeeds for anything"
    )


def _configuration_ids(s3, bucket: str) -> list[str]:
    """Every configuration Id, sorted, following ContinuationToken (100 documents per page)."""
    ids: list[str] = []
    token = None
    while True:
        kwargs = {"Bucket": bucket}
        if token:
            kwargs["ContinuationToken"] = token
        resp = s3.list_bucket_inventory_configurations(**kwargs)
        ids += [c["Id"] for c in resp.get("InventoryConfigurationList") or []]
        if not resp.get("IsTruncated"):
            return sorted(ids)
        token = resp["NextContinuationToken"]


def _error(fn) -> tuple[str, str]:
    """(code, message) of the AWS error fn() raises; raises when the call unexpectedly SUCCEEDS."""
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
    """Delete every object version and delete marker, then the bucket; anything but NoSuchBucket raises."""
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
