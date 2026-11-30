"""bulk-import-adaptive-csv-values-readable-after-completion."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-import-adaptive-csv-values-readable-after-completion"
GROUP = "data-plane"
SERVICES = ["iotsitewise"]

_COLUMNS = ["ASSET_ID", "PROPERTY_ID", "DATA_TYPE", "TIMESTAMP_SECONDS", "VALUE"]
_JOB_TERMINAL = {"COMPLETED", "COMPLETED_WITH_FAILURES", "FAILED", "CANCELLED"}


def _swallow_not_found(undo, *codes):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _remove_bucket(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _until_gone(delete, describe):
    def undo() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        deadline = time.monotonic() + 40
        while time.monotonic() < deadline:
            try:
                describe()
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            time.sleep(2)
        raise AssertionError("resource still readable after its delete was accepted")

    return undo


def _until_active(read, field, budget_s, cap_s=None):
    state = None
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        state = read()[field]["state"]
        if state == "ACTIVE":
            return
        if state == "FAILED":
            raise AssertionError(f"{field} reached FAILED instead of ACTIVE")
        time.sleep(2)
    if cap_s is not None and budget_s < cap_s:
        raise TimeoutError(f"{field} stayed {state!r}: the run budget ended first; not graded")
    raise AssertionError(f"{field} stayed {state!r}, never ACTIVE")


def _job_outcome(sw, job_id, budget_s=45, cap_s=None):
    status = None
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        status = sw.describe_bulk_import_job(jobId=job_id)["jobStatus"]
        if status in _JOB_TERMINAL:
            return status
        time.sleep(2)
    if cap_s is not None and budget_s < cap_s:
        raise TimeoutError(
            f"bulk import job still {status!r}: the run budget ended first; not graded"
        )
    raise AssertionError(f"bulk import job still {status!r} after polling")


def _job_ids(sw, status):
    found = set()
    token = None
    while True:
        kwargs = {"filter": status, "maxResults": 250}
        if token:
            kwargs["nextToken"] = token
        page = sw.list_bulk_import_jobs(**kwargs)
        found.update(j["id"] for j in page["jobSummaries"])
        token = page.get("nextToken")
        if not token:
            return found


def _budget(ctx, cap_s):
    """Seconds a wait may take: ``cap_s``, held under the time left less 60 s, or half of it."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - 60, left / 2)))


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A bulk import job with adaptive ingestion reads a CSV from S3, completes, and the rows it
    held become the property's history in timestamp order and its latest value.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/userguide/CreateBulkImportJob.html
    """
    sw = ctx.client("iotsitewise")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-bulkread-")
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_swallow_not_found(lambda: _remove_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    role = ctx.unique_name("sim2real-bulkread-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "iotsitewise.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_swallow_not_found(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket", "s3:GetBucketLocation"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }],
    }
    iam.put_role_policy(RoleName=role, PolicyName="read-import-files", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_swallow_not_found(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-import-files"), "NoSuchEntity"
    ))

    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-bulkread-model-"),
        assetModelProperties=[
            {"name": "pressure", "dataType": "DOUBLE", "unit": "kPa", "type": {"measurement": {}}}
        ],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(_until_gone(
        lambda: sw.delete_asset_model(assetModelId=model_id),
        lambda: sw.describe_asset_model(assetModelId=model_id),
    ))
    _until_active(
        lambda: sw.describe_asset_model(assetModelId=model_id),
        "assetModelStatus",
        _budget(ctx, 180),
        180,
    )
    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-bulkread-asset-"),
        assetModelId=model_id,
        tags={"sim2real": CHECK},
    )["assetId"]
    ctx.on_cleanup(_until_gone(
        lambda: sw.delete_asset(assetId=asset_id),
        lambda: sw.describe_asset(assetId=asset_id),
    ))
    _until_active(
        lambda: sw.describe_asset(assetId=asset_id), "assetStatus", _budget(ctx, 180), 180
    )
    prop_id = sw.describe_asset(assetId=asset_id)["assetProperties"][0]["id"]

    start = int(time.time()) - 1800
    rows = [(start + 120, 101.75), (start, 99.5)]  # file order differs from time order
    body = "".join(f"{asset_id},{prop_id},DOUBLE,{t},{v}\n" for t, v in rows)
    s3.put_object(Bucket=bucket, Key="readings/batch.csv", Body=body.encode())

    # fixed-wait: a new IAM role exposes no signal that it has become assumable by the service.
    time.sleep(8)
    job_name = ctx.unique_name("sim2real-bulkread-job-")
    created = sw.create_bulk_import_job(
        jobName=job_name,
        jobRoleArn=role_arn,
        files=[{"bucket": bucket, "key": "readings/batch.csv"}],
        errorReportLocation={"bucket": bucket, "prefix": "import-errors/"},
        jobConfiguration={"fileFormat": {"csv": {"columnNames": _COLUMNS}}},
        adaptiveIngestion=True,
        deleteFilesAfterImport=False,
    )
    job_id = created["jobId"]
    # The job reads the bucket with the role: both outlive it.
    ctx.on_cleanup(lambda: _job_outcome(sw, job_id))
    assert created["jobName"] == job_name, f"create echoed jobName {created['jobName']!r}"
    assert created["jobStatus"] in ("PENDING", "RUNNING"), (
        f"a new job reported {created['jobStatus']!r}, expected PENDING or RUNNING"
    )

    outcome = _job_outcome(sw, job_id, _budget(ctx, 600), 600)
    assert outcome == "COMPLETED", f"bulk import job ended {outcome!r}, expected COMPLETED"
    described = sw.describe_bulk_import_job(jobId=job_id)
    assert described["adaptiveIngestion"] is True, (
        f"describe reported adaptiveIngestion={described.get('adaptiveIngestion')!r}"
    )
    assert described["files"] == [{"bucket": bucket, "key": "readings/batch.csv"}], (
        f"describe reported files {described['files']!r}"
    )
    assert job_id in _job_ids(sw, "COMPLETED"), "ListBulkImportJobs filter=COMPLETED omits the job"

    expected = sorted(rows)
    history = []
    timeout_s = _budget(ctx, 120)
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        history = sw.get_asset_property_value_history(
            assetId=asset_id, propertyId=prop_id,
            startDate=start - 60, endDate=start + 300, timeOrdering="ASCENDING",
        )["assetPropertyValueHistory"]
        if len(history) >= len(rows):
            break
        time.sleep(2)
    if len(history) < len(rows) and timeout_s < 120:
        raise TimeoutError(
            "the imported history was not readable: the run budget ended first; not graded"
        )
    got = [(p["timestamp"]["timeInSeconds"], p["value"]["doubleValue"], p["quality"]) for p in history]
    assert got == [(t, v, "GOOD") for t, v in expected], (
        f"history after the import was {got!r}, expected {expected!r} with quality GOOD"
    )

    latest = sw.batch_get_asset_property_value(
        entries=[{"entryId": "now", "assetId": asset_id, "propertyId": prop_id}]
    )
    assert latest["errorEntries"] == [], f"latest-value read failed: {latest['errorEntries']!r}"
    value = latest["successEntries"][0]["assetPropertyValue"]
    pair = (value["timestamp"]["timeInSeconds"], value["value"]["doubleValue"])
    assert pair == expected[-1], f"latest value was {pair!r}, expected the newest row {expected[-1]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
