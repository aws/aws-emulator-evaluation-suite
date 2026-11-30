"""s3-inventory-put-rejected-when-the-document-id-differs-from-the-parameter."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-inventory-put-rejected-when-the-document-id-differs-from-the-parameter"
GROUP = "inventory-config-rejected"
SERVICES = ["s3"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A document Id that differs from the ?id= parameter is rejected IdMismatch with S3's own
    message, not the metrics-configuration sibling's generic MalformedXML, and nothing is stored.
    """
    s3 = ctx.client("s3")

    dest = _new_bucket(ctx, s3, "sim2real-scn-inv-dst-")
    src = _new_bucket(ctx, s3, "sim2real-scn-inv-src-")
    doc = {
        "Id": "DocumentId",
        "IsEnabled": True,
        "IncludedObjectVersions": "Current",
        "Schedule": {"Frequency": "Daily"},
        "Destination": {"S3BucketDestination": {
            "Bucket": f"arn:aws:s3:::{dest}", "Format": "CSV"}},
    }

    # Break exactly one thing: the parameter id, while the document stays valid on its own.
    code, message = _rejection(
        lambda: s3.put_bucket_inventory_configuration(
            Bucket=src, Id="ParameterId", InventoryConfiguration=doc))
    assert code == "IdMismatch", (
        f"a document id that differs from the ?id= parameter must be rejected IdMismatch; got "
        f"{code!r}. Accepting it stores the configuration under an id the caller cannot predict"
    )
    assert message == "Document ID does not match the specified configuration ID.", (
        f"IdMismatch must carry S3's own message; got {message!r}"
    )

    ids = _configuration_ids(s3, src)
    assert ids == [], (
        f"the effect must be absent: the rejected put must have stored nothing under either id, so "
        f"the bucket should list no configurations; it lists {ids!r}"
    )

    # Positive control in the same file: the same document with matching ids is accepted.
    s3.put_bucket_inventory_configuration(
        Bucket=src, Id="DocumentId", InventoryConfiguration=doc)
    ids = _configuration_ids(s3, src)
    assert ids == ["DocumentId"], (
        f"the control put with matching ids must store exactly ['DocumentId']; the bucket lists "
        f"{ids!r} — without this control the rejection above is satisfied by an emulator whose put "
        f"never succeeds"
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


def _rejection(fn) -> tuple[str, str]:
    """(code, message) of the AWS error fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call succeeded where real AWS rejects it; it returned {result!r}")


def _new_bucket(ctx, s3, prefix: str) -> str:
    """A uniquely-named bucket whose empty-and-delete teardown is registered immediately."""
    name = ctx.unique_name(prefix)
    params = {"Bucket": name}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket."""
    try:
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
