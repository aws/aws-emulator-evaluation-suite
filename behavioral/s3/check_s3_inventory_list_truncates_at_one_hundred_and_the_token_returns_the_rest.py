"""s3-inventory-list-truncates-at-one-hundred-and-the-token-returns-the-rest."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-inventory-list-truncates-at-one-hundred-and-the-token-returns-the-rest"
GROUP = "inventory-config-representation"
SERVICES = ["s3"]

#: One past the page size: ListBucketInventoryConfigurations takes no MaxResults, so 101
#: configurations are the only way to reach the boundary.
_N = 101
_PAGE = 100


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListBucketInventoryConfigurations pages at 100: the token returns exactly the remainder once,
    the second page echoes the token, and IsTruncated flips from true to false.
    """
    s3 = ctx.client("s3")

    dest = _new_bucket(ctx, s3, "sim2real-scn-inv-dst-")
    src = _new_bucket(ctx, s3, "sim2real-scn-inv-src-")
    dest_arn = f"arn:aws:s3:::{dest}"

    want = [f"cfg{i:04d}" for i in range(_N)]
    for cfg_id in want:
        s3.put_bucket_inventory_configuration(
            Bucket=src, Id=cfg_id,
            InventoryConfiguration={
                "Id": cfg_id,
                "IsEnabled": True,
                "IncludedObjectVersions": "Current",
                "Schedule": {"Frequency": "Daily"},
                "Destination": {"S3BucketDestination": {"Bucket": dest_arn, "Format": "CSV"}},
            },
        )

    page1 = s3.list_bucket_inventory_configurations(Bucket=src)
    ids1 = [c["Id"] for c in page1.get("InventoryConfigurationList") or []]
    assert len(ids1) == _PAGE, (
        f"with {_N} configurations written the first page must hold exactly {_PAGE}; it held "
        f"{len(ids1)}"
    )
    assert page1.get("IsTruncated") is True, (
        f"the first page must report IsTruncated=True; it reported {page1.get('IsTruncated')!r} — an "
        f"emulator that returns everything on one page strands every token-following caller"
    )
    token = page1.get("NextContinuationToken")
    assert isinstance(token, str) and token, (
        f"a truncated page must carry a NextContinuationToken; got {token!r}"
    )
    assert "ContinuationToken" not in page1, (
        f"an unpaginated FIRST request must not echo a ContinuationToken it was never sent; the "
        f"response carried {page1.get('ContinuationToken')!r}"
    )

    page2 = s3.list_bucket_inventory_configurations(Bucket=src, ContinuationToken=token)
    ids2 = [c["Id"] for c in page2.get("InventoryConfigurationList") or []]
    assert len(ids2) == _N - _PAGE, (
        f"the second page must hold the remaining {_N - _PAGE}; it held {len(ids2)}: {ids2!r}"
    )
    assert page2.get("IsTruncated") is False, (
        f"the last page must report IsTruncated=False; it reported {page2.get('IsTruncated')!r}"
    )
    assert page2.get("ContinuationToken") == token, (
        f"the second page must echo the token it was sent; it echoed "
        f"{page2.get('ContinuationToken')!r} for a request carrying {token!r}"
    )
    assert "NextContinuationToken" not in page2, (
        f"a final page must not offer another token; it offered "
        f"{page2.get('NextContinuationToken')!r}"
    )
    assert sorted(ids1 + ids2) == want, (
        f"the two pages together must be exactly the {_N} configurations written with no duplicate "
        f"and no loss; they were {len(ids1 + ids2)} ids, {len(set(ids1 + ids2))} distinct"
    )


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
    """Delete every object version and delete marker, then the bucket.

    Inventory configurations are bucket sub-resources and go with the bucket.
    """
    try:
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
