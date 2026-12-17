"""bulk-import-delete-files-after-import-removes-only-its-source."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-import-delete-files-after-import-removes-only-its-source"
GROUP = "data-plane"
SERVICES = ["iotsitewise", "s3"]

_CSV_LAYOUT = ["ASSET_ID", "PROPERTY_ID", "DATA_TYPE", "TIMESTAMP_SECONDS", "VALUE"]
_DONE = ("COMPLETED", "COMPLETED_WITH_FAILURES", "FAILED", "CANCELLED")
_UUID_FORM = (
    r"(?!00000000-0000-0000-0000-000000000000)"
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
)


def _shaped(value, label):
    """Return ``value`` once it matches the IoT SiteWise ID form the model documents."""
    assert isinstance(value, str) and re.fullmatch(_UUID_FORM, value), (
        f"{label} does not have the documented ID form: {value!r}"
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


def _drop_bucket(s3, bucket):
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _window(ctx, want_s):
    """A poll deadline of ``want_s`` seconds, kept inside what the run has left."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return max(5.0, min(want_s, left - 90))


def _await_active(read, label, budget_s):
    state = None
    end = time.monotonic() + budget_s
    while time.monotonic() < end:
        state = read()["state"]
        if state == "ACTIVE":
            return
        if state == "FAILED":
            raise AssertionError(f"{label} provisioning ended FAILED")
        time.sleep(2)
    raise AssertionError(f"{label} still {state!r} when the wait ended")


def _gone_after(delete, read, budget_s=60):
    """Delete, then read until the service answers not-found."""

    def undo() -> None:
        delete()
        end = time.monotonic() + budget_s
        while time.monotonic() < end:
            try:
                read()
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            time.sleep(2)
        raise AssertionError("still readable after the delete was accepted")

    return undo


def _finish(sw, job_id, budget_s):
    status = None
    end = time.monotonic() + budget_s
    while time.monotonic() < end:
        status = sw.describe_bulk_import_job(jobId=job_id)["jobStatus"]
        if status in _DONE:
            return status
        time.sleep(2)
    raise AssertionError(f"import job still {status!r} when the wait ended")


def _head_status(s3, bucket, key):
    try:
        s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        return int(exc.response["ResponseMetadata"]["HTTPStatusCode"])
    return 200


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """With deleteFilesAfterImport true a completed bulk import removes its source object from S3,
    while a twin job with it false leaves its own object byte-for-byte; both rows are ingested.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/APIReference/API_CreateBulkImportJob.html
    """
    sw = ctx.client("iotsitewise")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    label = {"sim2real": CHECK}

    bucket = ctx.unique_name("sim2real-xsvc-purge-").lower()
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    role_name = ctx.unique_name("sim2real-xsvc-purge-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "iotsitewise.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    role_form = rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role_name)}"
    assert re.fullmatch(role_form, role_arn), (
        f"the created role's ARN does not name this account and role: {role_arn!r}"
    )
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:ListBucket",
                   "s3:GetBucketLocation"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
    }]}
    iam.put_role_policy(RoleName=role_name, PolicyName="import-source", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="import-source"), "NoSuchEntity"
    ))

    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-xsvc-purge-model-"),
        assetModelProperties=[{
            "name": "flow", "dataType": "DOUBLE", "unit": "L/min", "type": {"measurement": {}},
        }],
        tags=label,
    )["assetModelId"]
    _shaped(model_id, "assetModelId")
    ctx.on_cleanup(_teardown(_gone_after(
        lambda: sw.delete_asset_model(assetModelId=model_id),
        lambda: sw.describe_asset_model(assetModelId=model_id),
    ), "ResourceNotFoundException"))
    _await_active(lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"],
                  "asset model", _window(ctx, 180))
    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-xsvc-purge-asset-"), assetModelId=model_id, tags=label,
    )["assetId"]
    _shaped(asset_id, "assetId")
    ctx.on_cleanup(_teardown(_gone_after(
        lambda: sw.delete_asset(assetId=asset_id),
        lambda: sw.describe_asset(assetId=asset_id),
    ), "ResourceNotFoundException"))
    _await_active(lambda: sw.describe_asset(assetId=asset_id)["assetStatus"], "asset",
                  _window(ctx, 180))
    prop_id = _shaped(sw.describe_asset(assetId=asset_id)["assetProperties"][0]["id"],
                      "the asset's property id")

    base = int(time.time()) - 2400
    kept_key, purged_key = "incoming/retain.csv", "incoming/purge.csv"
    kept_body = f"{asset_id},{prop_id},DOUBLE,{base},41.25\n".encode()
    purged_body = f"{asset_id},{prop_id},DOUBLE,{base + 60},43.5\n".encode()
    s3.put_object(Bucket=bucket, Key=kept_key, Body=kept_body)
    s3.put_object(Bucket=bucket, Key=purged_key, Body=purged_body)

    # fixed-wait: the service assumes the new role on its own side, and IAM exposes no signal of
    # when that becomes possible.
    time.sleep(10)
    jobs = {}
    for key, purge in ((kept_key, False), (purged_key, True)):
        name = ctx.unique_name("sim2real-xsvc-purge-job-")
        made = sw.create_bulk_import_job(
            jobName=name,
            jobRoleArn=role_arn,
            files=[{"bucket": bucket, "key": key}],
            errorReportLocation={"bucket": bucket, "prefix": "rejects/"},
            jobConfiguration={"fileFormat": {"csv": {"columnNames": _CSV_LAYOUT}}},
            adaptiveIngestion=True,
            deleteFilesAfterImport=purge,
        )
        job_id = made["jobId"]
        # The job reads the bucket through the role, so both stay until the job is terminal.
        ctx.on_cleanup(lambda j=job_id: _finish(sw, j, 300))
        _shaped(job_id, "jobId")
        assert made["jobName"] == name, f"create returned jobName {made['jobName']!r}, sent {name!r}"
        jobs[purge] = job_id

    for purge, job_id in jobs.items():
        ended = _finish(sw, job_id, _window(ctx, 600))
        assert ended == "COMPLETED", (
            f"job with deleteFilesAfterImport={purge} ended {ended!r}, expected COMPLETED"
        )
        seen = sw.describe_bulk_import_job(jobId=job_id)["deleteFilesAfterImport"]
        assert seen is purge, f"describe reported deleteFilesAfterImport={seen!r}, sent {purge!r}"

    # The source object is removed after ingestion; wait for S3 to answer 404 for it.
    status = None
    end = time.monotonic() + _window(ctx, 120)
    while time.monotonic() < end:
        status = _head_status(s3, bucket, purged_key)
        if status == 404:
            break
        time.sleep(2)
    assert status == 404, f"HeadObject on the purged source answered {status!r}, expected 404"

    kept = s3.get_object(Bucket=bucket, Key=kept_key)["Body"].read()
    assert kept == kept_body, f"the retained source now reads {kept!r}, expected {kept_body!r}"
    listed = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix="incoming/"):
        listed += [o["Key"] for o in page.get("Contents", [])]
    assert listed == [kept_key], f"objects under incoming/ are {listed!r}, expected only {kept_key!r}"

    want = [(base, 41.25), (base + 60, 43.5)]
    got = []
    end = time.monotonic() + _window(ctx, 120)
    while time.monotonic() < end:
        points = sw.get_asset_property_value_history(
            assetId=asset_id, propertyId=prop_id, startDate=base - 30, endDate=base + 600,
            timeOrdering="ASCENDING",
        )["assetPropertyValueHistory"]
        got = [(p["timestamp"]["timeInSeconds"], p["value"]["doubleValue"]) for p in points]
        if len(got) >= len(want):
            break
        time.sleep(2)
    assert got == want, f"property history is {got!r}, expected both imported rows {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
