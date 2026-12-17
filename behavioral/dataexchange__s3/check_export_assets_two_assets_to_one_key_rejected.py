"""export-assets-two-assets-to-one-key-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "export-assets-two-assets-to-one-key-rejected"
GROUP = "overly-permissive"
SERVICES = ["dataexchange", "s3"]

_ID = re.compile(r"[a-zA-Z0-9]{30,40}")
_SOURCES = {
    "regions/east.csv": b"region,stores\neast,41\n",
    "regions/west.csv": b"region,stores\nwest,38\nwest-coast,6\n",
}


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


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


def _keys(s3, bucket, prefix):
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix)
    return sorted(obj["Key"] for page in pages for obj in page.get("Contents", []))


def _job_types(dx, data_set_id, revision_id):
    pages = dx.get_paginator("list_jobs").paginate(DataSetId=data_set_id, RevisionId=revision_id)
    return sorted(job["Type"] for page in pages for job in page["Jobs"])


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An asset export sending two distinct assets to one S3 key fails with ValidationException, creates
    no job and writes no object; the same assets sent to two keys land with their own bytes.

    Reference: https://docs.aws.amazon.com/data-exchange/latest/userguide/revision-export-keypatterns.html
    """
    dx = ctx.client("dataexchange")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-dxdup-").lower()
    location = {}
    if ctx.region != "us-east-1":
        location["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    for key, body in _SOURCES.items():
        s3.put_object(Bucket=bucket, Key=key, Body=body)

    data_set_id = dx.create_data_set(
        AssetType="S3_SNAPSHOT",
        Name=ctx.unique_name("sim2real-xsvc-dxdup-"),
        Description="sim2real regional store counts",
        Tags={"sim2real": CHECK},
    )["Id"]
    ctx.on_cleanup(lambda: _drop_data_set(dx, data_set_id))
    assert _ID.fullmatch(data_set_id), f"data set id {data_set_id!r} is not 30-40 alphanumerics"
    revision_id = dx.create_revision(DataSetId=data_set_id, Comment="regions")["Id"]
    assert _ID.fullmatch(revision_id), f"revision id {revision_id!r} is not 30-40 alphanumerics"
    imported = dx.create_job(
        Type="IMPORT_ASSETS_FROM_S3",
        Details={"ImportAssetsFromS3": {
            "DataSetId": data_set_id,
            "RevisionId": revision_id,
            "AssetSources": [{"Bucket": bucket, "Key": key} for key in sorted(_SOURCES)],
        }},
    )
    _run_job(ctx, dx, imported["Id"])
    assets = dx.list_revision_assets(DataSetId=data_set_id, RevisionId=revision_id)["Assets"]
    by_name = {a["Name"]: a["Id"] for a in assets}
    assert sorted(by_name) == sorted(_SOURCES), (
        f"the revision holds assets {sorted(by_name)!r}, expected {sorted(_SOURCES)!r}"
    )
    dx.update_revision(DataSetId=data_set_id, RevisionId=revision_id, Finalized=True)

    def _export(destinations):
        return dx.create_job(
            Type="EXPORT_ASSETS_TO_S3",
            Details={"ExportAssetsToS3": {
                "DataSetId": data_set_id,
                "RevisionId": revision_id,
                "AssetDestinations": [
                    {"AssetId": by_name[name], "Bucket": bucket, "Key": key} for name, key in destinations
                ],
            }},
        )

    code, message = _refusal(lambda: _export([(name, "combined/stores.csv") for name in sorted(_SOURCES)]))
    assert code == "ValidationException", f"two assets to one key were refused with {code!r}"
    assert message == (
        "The request was rejected because it attempted to export distinct assets to the same target "
        "Amazon S3 object. When no key is specified in the request, Asset name is used as the "
        "default target key."
    ), f"unexpected refusal message {message!r}"
    landed = _keys(s3, bucket, "combined/")
    assert landed == [], f"the refused export still wrote objects: {landed!r}"
    types = _job_types(dx, data_set_id, revision_id)
    assert types == ["IMPORT_ASSETS_FROM_S3"], f"the refused export left jobs behind: {types!r}"

    targets = {name: "combined/" + name.split("/")[-1] for name in sorted(_SOURCES)}
    _run_job(ctx, dx, _export(sorted(targets.items()))["Id"])
    landed = _keys(s3, bucket, "combined/")
    assert landed == sorted(targets.values()), (
        f"the export to distinct keys wrote {landed!r}, expected {sorted(targets.values())!r}"
    )
    for name, key in targets.items():
        body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
        assert body == _SOURCES[name], f"{key!r} holds {body!r}, expected the bytes of {name!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
