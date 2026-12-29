"""dataset-export-role-without-s3-write-policy-rejected."""
from __future__ import annotations

import csv
import io
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dataset-export-role-without-s3-write-policy-rejected"
GROUP = "permission-chain"
SERVICES = ["iam", "personalize", "s3"]

_NO_PUT_DATA = (
    "No data found in datasets for ingestionMode: PUT. If you have recently imported the data, "
    "please wait up to 15 minutes before trying to Export"
)
_NO_S3_WRITE = (
    "Insufficient privileges for writing data in S3. Please ensure that the supplied role is "
    "configured correctly."
)
_USERS = {"shopper-a": "gold", "shopper-b": "silver", "shopper-c": "bronze"}


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _wait(read, done, what, budget_s):
    """Poll ``read()`` until ``done`` holds for its value; raise naming the last value."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle within {budget_s:.0f}s; last {value!r}")
        time.sleep(pause)
        pause = min(15.0, pause * 1.5)


def _budget(ctx, want):
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    return max(30.0, min(want, left - 240.0))


def _delete_dataset(personalize, dataset_arn, budget_s):
    """Wait for this dataset's export jobs to end, delete it, and wait until it is gone."""
    _wait(
        lambda: [j["status"] for j in personalize.list_dataset_export_jobs(
            datasetArn=dataset_arn)["datasetExportJobs"]],
        lambda states: all(s in ("ACTIVE", "CREATE FAILED") for s in states),
        "export jobs of the dataset", budget_s)
    try:
        personalize.delete_dataset(datasetArn=dataset_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _wait(lambda: _status_or_gone(lambda: personalize.describe_dataset(
        datasetArn=dataset_arn)["dataset"]["status"]),
        lambda s: s == "GONE", "dataset deletion", budget_s)


def _delete_group(personalize, group_arn, budget_s):
    try:
        personalize.delete_dataset_group(datasetGroupArn=group_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _wait(lambda: _status_or_gone(lambda: personalize.describe_dataset_group(
        datasetGroupArn=group_arn)["datasetGroup"]["status"]),
        lambda s: s == "GONE", "dataset group deletion", budget_s)


def _status_or_gone(read):
    try:
        return read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _empty_and_delete_bucket(s3, bucket):
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _keys_under(s3, bucket, prefix):
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix)
    return sorted(o["Key"] for page in pages for o in page.get("Contents", []))


@tags("axis:rejection", "cap:c2", "cap:c4", "cap:c7", "concern:data-plane",
      "concern:negative-classes", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A dataset export whose role trusts Personalize but may not write the bucket is refused and
    writes nothing; once the role may write, the same request exports the users put to S3.

    Reference: https://docs.aws.amazon.com/personalize/latest/dg/export-permissions.html
    """
    personalize = ctx.client("personalize")
    events = ctx.client("personalize-events")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-pexp-").lower()[:63].rstrip("-")
    if ctx.region == "us-east-1":  # S3 refuses a us-east-1 LocationConstraint
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda b=bucket: _empty_and_delete_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [
        {"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "PersonalizeWritesExports",
            "Effect": "Allow",
            "Principal": {"Service": "personalize.amazonaws.com"},
            "Action": ["s3:PutObject", "s3:ListBucket"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }))

    role_name = ctx.unique_name("sim2real-xsvc-pexp-")[:64]
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Principal": {"Service": "personalize.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role_name)}",
                        role_arn), f"CreateRole returned an ARN of an unexpected form: {role_arn!r}"

    group_arn = personalize.create_dataset_group(
        name=ctx.unique_name("sim2real-xsvc-pexp-"),
        tags=[{"tagKey": "sim2real", "tagValue": CHECK}])["datasetGroupArn"]
    ctx.on_cleanup(lambda g=group_arn: _delete_group(personalize, g, 300.0))
    assert re.fullmatch(rf"arn:aws[a-z-]*:personalize:{re.escape(ctx.region)}:{ctx.account}"
                        r":dataset-group/sim2real-xsvc-pexp-.+", group_arn), (
        f"CreateDatasetGroup returned an ARN of an unexpected form: {group_arn!r}")
    group = _wait(lambda: personalize.describe_dataset_group(
        datasetGroupArn=group_arn)["datasetGroup"]["status"],
        lambda s: s in ("ACTIVE", "CREATE FAILED"), "dataset group creation", 300.0)
    assert group == "ACTIVE", f"dataset group ended {group!r}, not ACTIVE"

    schema_arn = personalize.create_schema(
        name=ctx.unique_name("sim2real-xsvc-pexp-"),
        schema=json.dumps({
            "type": "record", "name": "Users",
            "namespace": "com.amazonaws.personalize.schema",
            "fields": [{"name": "USER_ID", "type": "string"},
                       {"name": "TIER", "type": "string", "categorical": True}],
            "version": "1.0",
        }))["schemaArn"]
    ctx.on_cleanup(_teardown(lambda a=schema_arn: personalize.delete_schema(schemaArn=a),
                             "ResourceNotFoundException"))

    dataset_arn = personalize.create_dataset(
        name=ctx.unique_name("sim2real-xsvc-pexp-"), schemaArn=schema_arn,
        datasetGroupArn=group_arn, datasetType="Users",
        tags=[{"tagKey": "sim2real", "tagValue": CHECK}])["datasetArn"]
    ctx.on_cleanup(lambda d=dataset_arn: _delete_dataset(personalize, d, 600.0))
    assert dataset_arn == f"{group_arn.replace(':dataset-group/', ':dataset/')}/USERS", (
        f"CreateDataset returned {dataset_arn!r}, not the group's USERS dataset")
    ds = _wait(lambda: personalize.describe_dataset(datasetArn=dataset_arn)["dataset"]["status"],
               lambda s: s in ("ACTIVE", "CREATE FAILED"), "dataset creation", 300.0)
    assert ds == "ACTIVE", f"dataset ended {ds!r}, not ACTIVE"

    events.put_users(datasetArn=dataset_arn, users=[
        {"userId": uid, "properties": json.dumps({"tier": tier})} for uid, tier in _USERS.items()])

    job_name = ctx.unique_name("sim2real-xsvc-pexp-")[:63]
    path = f"s3://{bucket}/export/"

    def export():
        return personalize.create_dataset_export_job(
            jobName=job_name, datasetArn=dataset_arn, ingestionMode="PUT", roleArn=role_arn,
            jobOutput={"s3DataDestination": {"path": path}},
            tags=[{"tagKey": "sim2real", "tagValue": CHECK}])

    # Records put moments ago reach the export path within minutes; until then the export is
    # refused for missing data, which is not the refusal graded here.
    deadline = time.monotonic() + _budget(ctx, 870.0)
    pause = 2.0
    while True:
        got = _refusal(export)
        if got != ("InvalidInputException", _NO_PUT_DATA) or time.monotonic() > deadline:
            break
        time.sleep(pause)
        pause = min(60.0, pause * 1.5)
    assert got == ("InvalidInputException", _NO_S3_WRITE), (
        f"an export through a role with no S3 permission was refused with {got!r}")

    listed = {j["jobName"] for j in personalize.list_dataset_export_jobs(
        datasetArn=dataset_arn)["datasetExportJobs"]}
    assert job_name not in listed, f"the refused export job is listed: {sorted(listed)!r}"
    assert _keys_under(s3, bucket, "export/") == [], (
        f"the refused export wrote {_keys_under(s3, bucket, 'export/')!r}")

    iam.put_role_policy(RoleName=role_name, PolicyName="write-exports", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["s3:PutObject", "s3:ListBucket"],
                       "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}],
    }))
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role_policy(
        RoleName=n, PolicyName="write-exports"), "NoSuchEntity"))

    # A new role policy reaches the service after a short propagation delay, and records put
    # moments ago reach the export path within the documented 15 minutes.
    job_arn, err, denials, pause = None, None, 0, 2.0
    deadline = time.monotonic() + _budget(ctx, 960.0)
    for _ in range(25):
        try:
            job_arn = export()["datasetExportJobArn"]
            break
        except ClientError as exc:
            err = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            if err == ("InvalidInputException", _NO_S3_WRITE):
                denials += 1
                if denials >= 10:
                    raise
            elif err != ("InvalidInputException", _NO_PUT_DATA):
                raise
            if time.monotonic() > deadline:
                break
            time.sleep(pause)
            pause = min(60.0, pause * 1.5)
    assert job_arn is not None, (
        f"the export was still refused after the role gained S3 access: {err!r}")
    assert re.fullmatch(rf"arn:aws[a-z-]*:personalize:{re.escape(ctx.region)}:{ctx.account}"
                        rf":dataset-export-job/{re.escape(job_name)}", job_arn), (
        f"CreateDatasetExportJob returned an ARN of an unexpected form: {job_arn!r}")

    job = _wait(lambda: personalize.describe_dataset_export_job(
        datasetExportJobArn=job_arn)["datasetExportJob"],
        lambda j: j["status"] in ("ACTIVE", "CREATE FAILED"), "export job", _budget(ctx, 900.0))
    assert job["status"] == "ACTIVE", (
        f"export job ended {job['status']!r}: {job.get('failureReason')!r}")
    assert job["roleArn"] == role_arn and job["jobOutput"]["s3DataDestination"]["path"] == path, (
        f"export job describes role/output {job['roleArn']!r} {job['jobOutput']!r}")

    exported = {}
    for key in _keys_under(s3, bucket, "export/"):
        body = s3.get_object(Bucket=bucket, Key=key)["Body"].read().decode("utf-8")
        for row in csv.DictReader(io.StringIO(body)):
            if "USER_ID" in row:
                exported[row["USER_ID"]] = row.get("TIER")
    assert exported == _USERS, f"the export holds users {exported!r}, expected {_USERS!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
