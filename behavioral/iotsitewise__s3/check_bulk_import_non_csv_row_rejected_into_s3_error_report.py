"""bulk-import-non-csv-row-rejected-into-s3-error-report."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-import-non-csv-row-rejected-into-s3-error-report"
GROUP = "data-plane"
SERVICES = ["iotsitewise", "s3"]

_FIELDS = ["ASSET_ID", "PROPERTY_ID", "DATA_TYPE", "TIMESTAMP_SECONDS", "VALUE"]
_FINAL = ("COMPLETED", "COMPLETED_WITH_FAILURES", "FAILED", "CANCELLED")
_ID_PATTERN = re.compile(
    "(?!00000000-0000-0000-0000-000000000000)"
    "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
)


def _checked_id(value, source):
    """``value``, asserted to be the lowercase UUID the model's ID shape requires."""
    assert isinstance(value, str) and _ID_PATTERN.fullmatch(value), (
        f"{source} answered an id outside the ID pattern: {value!r}"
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


def _remove_bucket(s3, bucket):
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _limit(ctx, want_s):
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return time.monotonic() + max(5.0, min(want_s, left - 90))


def _until_active(read, what, until):
    state = None
    while time.monotonic() < until:
        state = read()["state"]
        if state == "ACTIVE":
            return
        if state == "FAILED":
            raise AssertionError(f"{what} reached FAILED")
        time.sleep(2)
    raise AssertionError(f"{what} remained {state!r}")


def _delete_and_confirm(delete, read):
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


def _terminal(sw, job_id, until):
    status = None
    while time.monotonic() < until:
        status = sw.describe_bulk_import_job(jobId=job_id)["jobStatus"]
        if status in _FINAL:
            return status
        time.sleep(2)
    raise AssertionError(f"import job remained {status!r}")


def _keys(s3, bucket, prefix):
    found = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        found += [o["Key"] for o in page.get("Contents", [])]
    return found


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A CSV bulk import file holding one valid row and one JSON line ingests only the CSV row,
    ends COMPLETED_WITH_FAILURES and writes an error report into the job's S3 error prefix.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/userguide/CreateBulkImportJob.html
    """
    sw = ctx.client("iotsitewise")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    tagmap = {"sim2real": CHECK}

    bucket = ctx.unique_name("sim2real-xsvc-badrow-").lower()
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_teardown(lambda: _remove_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    role = ctx.unique_name("sim2real-xsvc-badrow-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "iotsitewise.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole answered an ARN for another account or role: {role_arn!r}"
    )
    perms = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket", "s3:GetBucketLocation"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
    }]}
    iam.put_role_policy(RoleName=role, PolicyName="files-and-reports", PolicyDocument=json.dumps(perms))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="files-and-reports"), "NoSuchEntity"
    ))

    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-xsvc-badrow-model-"),
        assetModelProperties=[{
            "name": "humidity", "dataType": "DOUBLE", "unit": "%", "type": {"measurement": {}},
        }],
        tags=tagmap,
    )["assetModelId"]
    _checked_id(model_id, "CreateAssetModel")
    ctx.on_cleanup(_teardown(_delete_and_confirm(
        lambda: sw.delete_asset_model(assetModelId=model_id),
        lambda: sw.describe_asset_model(assetModelId=model_id),
    ), "ResourceNotFoundException"))
    _until_active(lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"],
                  "asset model", _limit(ctx, 180))
    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-xsvc-badrow-asset-"), assetModelId=model_id, tags=tagmap,
    )["assetId"]
    _checked_id(asset_id, "CreateAsset")
    ctx.on_cleanup(_teardown(_delete_and_confirm(
        lambda: sw.delete_asset(assetId=asset_id),
        lambda: sw.describe_asset(assetId=asset_id),
    ), "ResourceNotFoundException"))
    _until_active(lambda: sw.describe_asset(assetId=asset_id)["assetStatus"], "asset",
                  _limit(ctx, 180))
    prop_id = _checked_id(sw.describe_asset(assetId=asset_id)["assetProperties"][0]["id"],
                          "DescribeAsset")

    t = int(time.time()) - 2100
    good = f"{asset_id},{prop_id},DOUBLE,{t},63.5"
    bad = json.dumps({"assetId": asset_id, "propertyId": prop_id, "time": t + 30, "value": 64.0},
                     separators=(",", ":"))
    s3.put_object(Bucket=bucket, Key="batch/mixed.csv", Body=f"{good}\n{bad}\n".encode())

    # fixed-wait: the service assumes the new role on its own side, and IAM exposes no signal of
    # when that becomes possible.
    time.sleep(10)
    name = ctx.unique_name("sim2real-xsvc-badrow-job-")
    made = sw.create_bulk_import_job(
        jobName=name,
        jobRoleArn=role_arn,
        files=[{"bucket": bucket, "key": "batch/mixed.csv"}],
        errorReportLocation={"bucket": bucket, "prefix": "report/"},
        jobConfiguration={"fileFormat": {"csv": {"columnNames": _FIELDS}}},
        adaptiveIngestion=True,
        deleteFilesAfterImport=False,
    )
    job_id = made["jobId"]
    ctx.on_cleanup(lambda: _terminal(sw, job_id, time.monotonic() + 300))
    _checked_id(job_id, "CreateBulkImportJob")
    assert made["jobName"] == name, f"create returned jobName {made['jobName']!r}"

    ended = _terminal(sw, job_id, _limit(ctx, 600))
    assert ended == "COMPLETED_WITH_FAILURES", (
        f"a file with one non-CSV row ended {ended!r}, expected COMPLETED_WITH_FAILURES"
    )

    # The report object is written by the job; poll the error prefix until it is listed.
    reports = []
    until = _limit(ctx, 120)
    while time.monotonic() < until:
        reports = _keys(s3, bucket, "report/")
        if reports:
            break
        time.sleep(2)
    assert len(reports) == 1, f"objects under the error prefix: {len(reports)}, expected 1"
    assert reports[0].startswith(f"report/{name}_"), (
        f"the error report key does not start with the prefix and job name: {reports[0]!r}"
    )
    lines = s3.get_object(Bucket=bucket, Key=reports[0])["Body"].read().decode().splitlines()
    assert lines == [f"{bad},partialEntry,Unable to process row."], (
        f"the error report holds {lines!r}, expected only the JSON line marked unprocessable"
    )

    history = []
    until = _limit(ctx, 120)
    while time.monotonic() < until:
        history = [
            (p["timestamp"]["timeInSeconds"], p["value"]["doubleValue"])
            for p in sw.get_asset_property_value_history(
                assetId=asset_id, propertyId=prop_id, startDate=t - 60, endDate=t + 120,
            )["assetPropertyValueHistory"]
        ]
        if history:
            break
        time.sleep(2)
    assert history == [(t, 63.5)], f"property history is {history!r}, expected only the CSV row"
    source = s3.get_object(Bucket=bucket, Key="batch/mixed.csv")["Body"].read().decode()
    assert source == f"{good}\n{bad}\n", "the source file changed although it was kept"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
