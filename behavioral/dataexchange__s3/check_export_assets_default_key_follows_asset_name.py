"""export-assets-default-key-follows-asset-name."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "export-assets-default-key-follows-asset-name"
GROUP = "data-movement"
SERVICES = ["dataexchange", "s3"]

_ID = re.compile(r"[a-zA-Z0-9]{30,40}")
_SOURCE_KEY = "feeds/daily/quotes.csv"
_RENAMED = "published/quotes-final.csv"
_BODY = b"symbol,close\nAAA,10.10\nBBB,20.20\nCCC,30.30\n"


def _drop_bucket(s3, bucket):
    """Empty and delete the bucket; only NoSuchBucket counts as already gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drop_data_set(dx, data_set_id):
    try:
        dx.delete_data_set(DataSetId=data_set_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _new_bucket(ctx, s3, prefix):
    bucket = ctx.unique_name(prefix).lower()
    location = {}
    if ctx.region != "us-east-1":
        location["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _run_job(ctx, dx, job_id):
    """Start the job and poll it to COMPLETED; an ERROR state fails with the job's errors."""
    dx.start_job(JobId=job_id)
    left = ctx.time_left()
    cap = 120.0 if left is None else max(5.0, min(120.0, left - 30.0))
    deadline = time.monotonic() + cap
    while True:
        job = dx.get_job(JobId=job_id)
        if job["State"] == "COMPLETED":
            return job
        if job["State"] == "ERROR":
            raise AssertionError(f"job {job['Type']} ended in ERROR: {job.get('Errors')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"job {job['Type']} still {job['State']!r} after {cap:.0f}s")
        time.sleep(2)


def _keys(s3, bucket):
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
    return sorted(obj["Key"] for page in pages for obj in page.get("Contents", []))


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """An imported asset is named after its source key, and an asset export with no Key writes it under
    the asset's current name: the source key first, the new name once UpdateAsset renames it.

    Reference: https://docs.aws.amazon.com/data-exchange/latest/userguide/export-rev-s3-prog.html
    """
    dx = ctx.client("dataexchange")
    s3 = ctx.client("s3")

    source = _new_bucket(ctx, s3, "sim2real-xsvc-dxsrc-")
    s3.put_object(Bucket=source, Key=_SOURCE_KEY, Body=_BODY)
    sink = _new_bucket(ctx, s3, "sim2real-xsvc-dxdst-")

    data_set_id = dx.create_data_set(
        AssetType="S3_SNAPSHOT",
        Name=ctx.unique_name("sim2real-xsvc-dxname-"),
        Description="sim2real closing quotes",
        Tags={"sim2real": CHECK},
    )["Id"]
    ctx.on_cleanup(lambda: _drop_data_set(dx, data_set_id))
    assert _ID.fullmatch(data_set_id), f"data set id {data_set_id!r} is not 30-40 alphanumerics"
    revision_id = dx.create_revision(DataSetId=data_set_id, Comment="quotes")["Id"]
    assert _ID.fullmatch(revision_id), f"revision id {revision_id!r} is not 30-40 alphanumerics"

    imported = dx.create_job(
        Type="IMPORT_ASSETS_FROM_S3",
        Details={"ImportAssetsFromS3": {
            "DataSetId": data_set_id,
            "RevisionId": revision_id,
            "AssetSources": [{"Bucket": source, "Key": _SOURCE_KEY}],
        }},
    )
    _run_job(ctx, dx, imported["Id"])
    assets = dx.list_revision_assets(DataSetId=data_set_id, RevisionId=revision_id)["Assets"]
    assert [a["Name"] for a in assets] == [_SOURCE_KEY], (
        f"imported assets are named {[a['Name'] for a in assets]!r}, expected the source key"
    )
    asset_id = assets[0]["Id"]
    assert _ID.fullmatch(asset_id), f"asset id {asset_id!r} is not 30-40 alphanumerics"
    size = assets[0]["AssetDetails"]["S3SnapshotAsset"]["Size"]
    assert size == len(_BODY), f"the asset reports Size {size!r}, expected {len(_BODY)}"

    def _export_without_key():
        job = dx.create_job(
            Type="EXPORT_ASSETS_TO_S3",
            Details={"ExportAssetsToS3": {
                "DataSetId": data_set_id,
                "RevisionId": revision_id,
                "AssetDestinations": [{"AssetId": asset_id, "Bucket": sink}],
            }},
        )
        _run_job(ctx, dx, job["Id"])

    _export_without_key()
    landed = _keys(s3, sink)
    assert landed == [_SOURCE_KEY], f"the keyless export wrote {landed!r}, expected [{_SOURCE_KEY!r}]"
    body = s3.get_object(Bucket=sink, Key=_SOURCE_KEY)["Body"].read()
    assert body == _BODY, f"the exported object holds {body!r}, expected {_BODY!r}"

    dx.update_asset(DataSetId=data_set_id, RevisionId=revision_id, AssetId=asset_id, Name=_RENAMED)
    renamed = dx.get_asset(DataSetId=data_set_id, RevisionId=revision_id, AssetId=asset_id)["Name"]
    assert renamed == _RENAMED, f"GetAsset reads Name {renamed!r} after renaming to {_RENAMED!r}"

    _export_without_key()
    landed = _keys(s3, sink)
    assert landed == sorted([_SOURCE_KEY, _RENAMED]), (
        f"after the rename the sink holds {landed!r}, expected the old and the new name"
    )
    body = s3.get_object(Bucket=sink, Key=_RENAMED)["Body"].read()
    assert body == _BODY, f"the renamed export holds {body!r}, expected {_BODY!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
