"""bulk-import-concurrent-same-name-admits-one-job-rejected."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-import-concurrent-same-name-admits-one-job-rejected"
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


def _budget(ctx, cap_s):
    """Seconds a wait may take: ``cap_s``, held under the time left less 60 s, or half of it."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - 60, left / 2)))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")

def run(ctx) -> None:
    """Five concurrent bulk import jobs under one name admit exactly one; the other four are refused
    with ResourceAlreadyExistsException and only the admitted job is listed and completes.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/APIReference/API_CreateBulkImportJob.html
    """
    sw = ctx.client("iotsitewise")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-concurre-")
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_swallow_not_found(lambda: _remove_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    role = ctx.unique_name("sim2real-concurre-role-")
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
        assetModelName=ctx.unique_name("sim2real-concurre-model-"),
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
        assetName=ctx.unique_name("sim2real-concurre-asset-"),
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

    start = int(time.time()) - 1200
    s3.put_object(Bucket=bucket, Key="readings/batch.csv",
                  Body=f"{asset_id},{prop_id},DOUBLE,{start},42.0\n".encode())

    # fixed-wait: a new IAM role exposes no signal that it has become assumable by the service.
    time.sleep(8)
    request = {
        "jobRoleArn": role_arn,
        "files": [{"bucket": bucket, "key": "readings/batch.csv"}],
        "errorReportLocation": {"bucket": bucket, "prefix": "import-errors/"},
        "jobConfiguration": {"fileFormat": {"csv": {"columnNames": _COLUMNS}}},
        "adaptiveIngestion": True,
    }
    job_name = ctx.unique_name("sim2real-namedjob-")
    def attempt():
        try:
            return ("ok", sw.create_bulk_import_job(jobName=job_name, **request)["jobId"])
        except ClientError as exc:
            return ("err", (exc.response["Error"]["Code"], exc.response["Error"]["Message"]))

    with ThreadPoolExecutor(max_workers=5) as pool:
        results = list(pool.map(lambda _: attempt(), range(5)))
    winners = [v for kind, v in results if kind == "ok"]
    for job_id in winners:
        ctx.on_cleanup(lambda j=job_id: _job_outcome(sw, j))
    refusals = [v for kind, v in results if kind == "err"]
    assert len(winners) == 1, f"{len(winners)} of 5 concurrent creates with one name were accepted"
    expected = ("ResourceAlreadyExistsException", f"Bulk Import Job {job_name} in use")
    assert refusals == [expected] * 4, f"the losing creates answered {refusals!r}"

    named = []
    token = None
    while True:
        page = sw.list_bulk_import_jobs(**({"nextToken": token} if token else {}))
        named.extend(j["id"] for j in page["jobSummaries"] if j["name"] == job_name)
        token = page.get("nextToken")
        if not token:
            break
    assert named == winners, f"{len(named)} job(s) listed under the contested name, expected 1"
    described = sw.describe_bulk_import_job(jobId=winners[0])
    assert described["jobName"] == job_name, f"the winning job is named {described['jobName']!r}"
    outcome = _job_outcome(sw, winners[0], _budget(ctx, 600), 600)
    assert outcome == "COMPLETED", "the one admitted job did not complete"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
