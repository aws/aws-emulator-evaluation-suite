"""export-revisions-of-owned-data-set-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "export-revisions-of-owned-data-set-rejected"
GROUP = "overly-permissive"
SERVICES = ["dataexchange", "s3"]

_ID = re.compile(r"[a-zA-Z0-9]{30,40}")
_BODY = b"entry,amount\n7,19.50\n8,4.25\n"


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
    """EXPORT_REVISIONS_TO_S3 on a data set this account owns fails with ValidationException and writes
    nothing to the bucket, while EXPORT_ASSETS_TO_S3 of the same finalized revision lands its bytes.

    Reference: https://docs.aws.amazon.com/data-exchange/latest/userguide/export-rev-s3-prog.html
    """
    dx = ctx.client("dataexchange")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-dxrev-").lower()
    location = {}
    if ctx.region != "us-east-1":
        location["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="source/ledger.csv", Body=_BODY)

    data_set = dx.create_data_set(
        AssetType="S3_SNAPSHOT",
        Name=ctx.unique_name("sim2real-xsvc-dxrev-"),
        Description="sim2real ledger snapshots",
        Tags={"sim2real": CHECK},
    )
    data_set_id = data_set["Id"]
    ctx.on_cleanup(lambda: _drop_data_set(dx, data_set_id))
    assert _ID.fullmatch(data_set_id), f"data set id {data_set_id!r} is not 30-40 alphanumerics"
    assert data_set["Origin"] == "OWNED", f"a created data set reported Origin {data_set['Origin']!r}"

    revision_id = dx.create_revision(DataSetId=data_set_id, Comment="ledger")["Id"]
    assert _ID.fullmatch(revision_id), f"revision id {revision_id!r} is not 30-40 alphanumerics"
    imported = dx.create_job(
        Type="IMPORT_ASSETS_FROM_S3",
        Details={"ImportAssetsFromS3": {
            "DataSetId": data_set_id,
            "RevisionId": revision_id,
            "AssetSources": [{"Bucket": bucket, "Key": "source/ledger.csv"}],
        }},
    )
    _run_job(ctx, dx, imported["Id"])
    assets = dx.list_revision_assets(DataSetId=data_set_id, RevisionId=revision_id)["Assets"]
    assert [a["Name"] for a in assets] == ["source/ledger.csv"], (
        f"the revision holds assets {[a['Name'] for a in assets]!r}, expected the one imported object"
    )
    dx.update_revision(DataSetId=data_set_id, RevisionId=revision_id, Finalized=True)

    code, message = _refusal(lambda: dx.create_job(
        Type="EXPORT_REVISIONS_TO_S3",
        Details={"ExportRevisionsToS3": {
            "DataSetId": data_set_id,
            "RevisionDestinations": [{
                "Bucket": bucket,
                "RevisionId": revision_id,
                "KeyPattern": "${Revision.Id}/${Asset.Name}",
            }],
        }},
    ))
    assert code == "ValidationException", f"exporting an owned revision was refused with {code!r}"
    assert message == (
        "Cannot start the requested Job. Jobs with Type EXPORT_REVISIONS_TO_S3 are not compatible "
        "with Data Sets where the value for Origin is OWNED."
    ), f"unexpected refusal message {message!r}"

    landed = _keys(s3, bucket, f"{revision_id}/")
    assert landed == [], f"the refused revision export still wrote objects: {landed!r}"
    types = _job_types(dx, data_set_id, revision_id)
    assert "EXPORT_REVISIONS_TO_S3" not in types, f"the refused export left a job behind: {types!r}"

    target = f"{revision_id}/ledger.csv"
    exported = dx.create_job(
        Type="EXPORT_ASSETS_TO_S3",
        Details={"ExportAssetsToS3": {
            "DataSetId": data_set_id,
            "RevisionId": revision_id,
            "AssetDestinations": [{"AssetId": assets[0]["Id"], "Bucket": bucket, "Key": target}],
        }},
    )
    _run_job(ctx, dx, exported["Id"])
    landed = _keys(s3, bucket, f"{revision_id}/")
    assert landed == [target], f"the asset export wrote {landed!r}, expected only {target!r}"
    body = s3.get_object(Bucket=bucket, Key=target)["Body"].read()
    assert body == _BODY, f"the exported object holds {body!r}, expected the imported bytes {_BODY!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
