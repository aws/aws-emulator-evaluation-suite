"""s3-bulk-delete-reports-per-key-results-after-prefix-move."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3-bulk-delete-reports-per-key-results-after-prefix-move"
GROUP = "bulk-delete"
SERVICES = ["s3"]

# File names encode a year and the cleanup is a client-side filter over them. Two years survive
# and two do not, so deleting everything or nothing fails on cardinality alone.
_SEED = {
    "reports/deals-2022-q1.csv": "deal_id,status\nD1,ACTIVE\n",
    "reports/deals-2023-q4.csv": "deal_id,status\nD2,ARCHIVED\n",
    "reports/deals-2024-q2.csv": "deal_id,status\nD3,ACTIVE\n",
    "reports/deals-2025-q1.csv": "deal_id,status\nD4,ACTIVE\n",
}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A prefix move empties the source and fills the destination; a bulk delete then reports
    every key it was handed in Deleted, including a never-uploaded key (DeleteObject is
    idempotent), with no Errors, and the keys outside the delete set survive unchanged.
    """
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-scn-move-")
    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))

    for key, body in _SEED.items():
        s3.put_object(Bucket=bucket, Key=key, Body=body.encode())

    # Cardinality of the SOURCE first: a move asserted over an empty source proves nothing.
    src_keys = _list_keys(s3, bucket, "reports/")
    assert src_keys == sorted(_SEED), (
        f"setup seeded {sorted(_SEED)} under reports/ but listing returned {src_keys!r}"
    )

    for key in src_keys:
        s3.copy_object(
            Bucket=bucket,
            Key=key.replace("reports/", "corrected/", 1),
            CopySource={"Bucket": bucket, "Key": key},
        )
    s3.delete_objects(
        Bucket=bucket, Delete={"Objects": [{"Key": k} for k in src_keys], "Quiet": False}
    )

    src_after = _poll_until(
        lambda: _list_keys(s3, bucket, "reports/"),
        lambda ks: ks == [],
        timeout_s=60.0,
        interval_s=2.0,
        description=f"{bucket} prefix reports/ drains to empty",
    )
    assert src_after == [], f"source prefix reports/ still holds {src_after!r} after the move"

    dest_keys = _list_keys(s3, bucket, "corrected/")
    assert len(dest_keys) == len(_SEED), (
        f"destination prefix corrected/ holds {len(dest_keys)} keys, expected {len(_SEED)}: "
        f"{dest_keys!r}"
    )

    # --- the cleanup: one bulk delete over the pre-2024 names PLUS a key that does not exist.
    doomed = [k for k in dest_keys if "2022" in k or "2023" in k]
    assert len(doomed) == 2, f"expected 2 pre-2024 keys in {dest_keys!r}, matched {doomed!r}"
    phantom = "corrected/deals-2021-never-uploaded.csv"
    resp = s3.delete_objects(
        Bucket=bucket,
        Delete={"Objects": [{"Key": k} for k in doomed + [phantom]], "Quiet": False},
    )

    reported = sorted(d["Key"] for d in resp.get("Deleted") or [])
    assert reported == sorted(doomed + [phantom]), (
        f"DeleteObjects reported {reported!r} deleted; it was handed "
        f"{sorted(doomed + [phantom])!r} and S3 reports an absent key as deleted, not as an error"
    )
    errors = resp.get("Errors") or []
    assert errors == [], (
        f"DeleteObjects returned per-key Errors {errors!r}; deleting an absent key is idempotent on "
        f"S3 and must not surface as an error"
    )

    survivors = _poll_until(
        lambda: _list_keys(s3, bucket, "corrected/"),
        lambda ks: len(ks) == 2,
        timeout_s=60.0,
        interval_s=2.0,
        description=f"{bucket} prefix corrected/ drains to the 2 post-2024 keys",
    )
    assert survivors == [
        "corrected/deals-2024-q2.csv",
        "corrected/deals-2025-q1.csv",
    ], f"the wrong keys survived the year filter: {survivors!r}"
    body = s3.get_object(Bucket=bucket, Key=survivors[0])["Body"].read().decode()
    assert body == _SEED["reports/deals-2024-q2.csv"], (
        f"the surviving object's body changed across the move: {body!r}"
    )


def _list_keys(s3, bucket: str, prefix: str) -> list[str]:
    """Every key under prefix, across all pages, sorted."""
    keys: list[str] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        keys.extend(o["Key"] for o in page.get("Contents") or [])
    return sorted(keys)


def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=1.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket."""
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])
            ]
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
