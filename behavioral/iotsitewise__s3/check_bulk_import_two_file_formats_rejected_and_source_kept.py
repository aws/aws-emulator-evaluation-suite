"""bulk-import-two-file-formats-rejected-and-source-kept."""
from __future__ import annotations

import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-import-two-file-formats-rejected-and-source-kept"
GROUP = "data-plane"
SERVICES = ["iotsitewise", "s3"]

_HEADERS = ["ASSET_ID", "PROPERTY_ID", "DATA_TYPE", "TIMESTAMP_SECONDS", "VALUE"]
_TERMINAL = ("COMPLETED", "COMPLETED_WITH_FAILURES", "FAILED", "CANCELLED")
# The model's ID pattern, shared by asset models, assets, properties and jobs.
_SITEWISE_ID = re.compile(
    r"(?!00000000-0000-0000-0000-000000000000)"
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
)


def _sitewise_id(value, what):
    """``value`` after asserting it has the model's ID form."""
    assert isinstance(value, str) and _SITEWISE_ID.fullmatch(value), (
        f"{what} is not a 36-character lowercase UUID: {value!r}"
    )
    return value


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that raises on anything but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was accepted, expected a refusal: {answer!r}")


def _clear_bucket(s3, bucket):
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _deadline(ctx, want_s):
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return time.monotonic() + max(5.0, min(want_s, left - 90))


def _ready(read, what, until):
    state = None
    while time.monotonic() < until:
        state = read()["state"]
        if state == "ACTIVE":
            return
        if state == "FAILED":
            raise AssertionError(f"{what} ended FAILED")
        time.sleep(2)
    raise AssertionError(f"{what} stayed {state!r}")


def _delete_then_absent(delete, read):
    def undo() -> None:
        delete()
        until = time.monotonic() + 60
        while time.monotonic() < until:
            try:
                read()
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            time.sleep(2)
        raise AssertionError("resource still readable after its delete")

    return undo


def _job_end(sw, job_id, until):
    status = None
    while time.monotonic() < until:
        status = sw.describe_bulk_import_job(jobId=job_id)["jobStatus"]
        if status in _TERMINAL:
            return status
        time.sleep(2)
    raise AssertionError(f"import job still {status!r}")


def _listed_jobs(sw):
    """Every bulk import job summary as ``{name: id}``, across all pages."""
    jobs, token = {}, None
    while True:
        page = sw.list_bulk_import_jobs(**({"nextToken": token} if token else {}))
        jobs.update((j["name"], j["id"]) for j in page["jobSummaries"])
        token = page.get("nextToken")
        if not token:
            return jobs


def _object_status(s3, bucket, key):
    try:
        s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        return int(exc.response["ResponseMetadata"]["HTTPStatusCode"])
    return 200


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A bulk import whose fileFormat names both csv and parquet is refused with
    InvalidRequestException, creates no job and leaves its S3 source in place despite
    deleteFilesAfterImport; the same request naming csv alone imports the row and removes the file.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/APIReference/API_JobConfiguration.html
    """
    # The two-member union must reach the service, so client-side validation is off.
    sw = ctx.client("iotsitewise", config=Config(parameter_validation=False))
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    marks = {"sim2real": CHECK}

    bucket = ctx.unique_name("sim2real-xsvc-twofmt-").lower()
    region_cfg = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **region_cfg)
    ctx.on_cleanup(_teardown(lambda: _clear_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    role = ctx.unique_name("sim2real-xsvc-twofmt-role-")
    assume = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "iotsitewise.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(assume),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned an ARN not naming this account and the role sent: {role_arn!r}"
    )
    access = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:ListBucket",
                   "s3:GetBucketLocation"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
    }]}
    iam.put_role_policy(RoleName=role, PolicyName="bucket-io", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="bucket-io"), "NoSuchEntity"
    ))

    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-xsvc-twofmt-model-"),
        assetModelProperties=[{
            "name": "torque", "dataType": "DOUBLE", "unit": "Nm", "type": {"measurement": {}},
        }],
        tags=marks,
    )["assetModelId"]
    _sitewise_id(model_id, "CreateAssetModel assetModelId")
    ctx.on_cleanup(_teardown(_delete_then_absent(
        lambda: sw.delete_asset_model(assetModelId=model_id),
        lambda: sw.describe_asset_model(assetModelId=model_id),
    ), "ResourceNotFoundException"))
    _ready(lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"],
           "asset model", _deadline(ctx, 180))
    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-xsvc-twofmt-asset-"), assetModelId=model_id, tags=marks,
    )["assetId"]
    _sitewise_id(asset_id, "CreateAsset assetId")
    ctx.on_cleanup(_teardown(_delete_then_absent(
        lambda: sw.delete_asset(assetId=asset_id),
        lambda: sw.describe_asset(assetId=asset_id),
    ), "ResourceNotFoundException"))
    _ready(lambda: sw.describe_asset(assetId=asset_id)["assetStatus"], "asset", _deadline(ctx, 180))
    prop_id = _sitewise_id(sw.describe_asset(assetId=asset_id)["assetProperties"][0]["id"],
                           "DescribeAsset property id")

    at = int(time.time()) - 1500
    key = "drop/readings.csv"
    payload = f"{asset_id},{prop_id},DOUBLE,{at},17.75\n".encode()
    s3.put_object(Bucket=bucket, Key=key, Body=payload)

    def submit(name, file_format):
        return sw.create_bulk_import_job(
            jobName=name,
            jobRoleArn=role_arn,
            files=[{"bucket": bucket, "key": key}],
            errorReportLocation={"bucket": bucket, "prefix": "failures/"},
            jobConfiguration={"fileFormat": file_format},
            adaptiveIngestion=True,
            deleteFilesAfterImport=True,
        )

    csv_only = {"csv": {"columnNames": _HEADERS}}
    both = {"csv": {"columnNames": _HEADERS}, "parquet": {}}

    # fixed-wait: the service assumes the new role on its own side, and IAM exposes no signal of
    # when that becomes possible.
    time.sleep(10)
    refused_name = ctx.unique_name("sim2real-xsvc-twofmt-bad-")
    got = _refusal(lambda: submit(refused_name, both))
    want = ("InvalidRequestException", "Job configuration must contain one job format.")
    assert got == want, f"the two-format request answered {got!r}, expected {want!r}"

    still = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert still == payload, f"the source after the refusal reads {still!r}, expected {payload!r}"

    good_name = ctx.unique_name("sim2real-xsvc-twofmt-ok-")
    made = submit(good_name, csv_only)
    job_id = made["jobId"]
    ctx.on_cleanup(lambda: _job_end(sw, job_id, time.monotonic() + 300))
    _sitewise_id(job_id, "CreateBulkImportJob jobId")
    assert made["jobName"] == good_name, f"create returned jobName {made['jobName']!r}"

    # The accepted job is the control: once the listing shows it, the refused name must be absent.
    listed = {}
    until = _deadline(ctx, 120)
    while time.monotonic() < until:
        listed = _listed_jobs(sw)
        if good_name in listed:
            break
        time.sleep(2)
    assert listed.get(good_name) == job_id, (
        f"ListBulkImportJobs never listed the accepted job under its id; {len(listed)} jobs listed"
    )
    assert refused_name not in listed, "ListBulkImportJobs lists the refused job's name"
    ended = _job_end(sw, job_id, _deadline(ctx, 600))
    assert ended == "COMPLETED", f"the csv-only job ended {ended!r}, expected COMPLETED"

    history = []
    until = _deadline(ctx, 120)
    while time.monotonic() < until:
        history = [
            (p["timestamp"]["timeInSeconds"], p["value"]["doubleValue"])
            for p in sw.get_asset_property_value_history(
                assetId=asset_id, propertyId=prop_id, startDate=at - 30, endDate=at + 30,
            )["assetPropertyValueHistory"]
        ]
        if history:
            break
        time.sleep(2)
    assert history == [(at, 17.75)], f"history after the csv-only job is {history!r}"

    status = None
    until = _deadline(ctx, 120)
    while time.monotonic() < until:
        status = _object_status(s3, bucket, key)
        if status == 404:
            break
        time.sleep(2)
    assert status == 404, f"HeadObject on the imported source answered {status!r}, expected 404"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
