"""dataset-export-unknown-kms-key-rejected."""
from __future__ import annotations

import csv
import io
import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dataset-export-unknown-kms-key-rejected"
GROUP = "encryption"
SERVICES = ["kms", "personalize", "s3"]

_NO_PUT_DATA = (
    "No data found in datasets for ingestionMode: PUT. If you have recently imported the data, "
    "please wait up to 15 minutes before trying to Export"
)
_NO_S3_WRITE = (
    "Insufficient privileges for writing data in S3. Please ensure that the supplied role is "
    "configured correctly."
)
_UNKNOWN_KEY = "The KMS key used in the S3 bucket can not be found"
_KEY_ACTIONS = ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey", "kms:ListGrants",
                "kms:CreateGrant"]
_USERS = {"reader-1": "north", "reader-2": "south"}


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


def _status_or_gone(read):
    try:
        return read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _retire_key(kms, key_id):
    """Schedule the key's deletion; a key already pending deletion counts as done."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if exc.response["Error"]["Code"] == "KMSInvalidStateException" \
                and state == "PendingDeletion":
            return
        raise


def _drop_dataset(personalize, dataset_arn, budget_s):
    """Let the dataset's export jobs end, delete the dataset and wait until it is gone."""
    _wait(lambda: [j["status"] for j in personalize.list_dataset_export_jobs(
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


def _drop_group(personalize, group_arn, budget_s):
    try:
        personalize.delete_dataset_group(datasetGroupArn=group_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _wait(lambda: _status_or_gone(lambda: personalize.describe_dataset_group(
        datasetGroupArn=group_arn)["datasetGroup"]["status"]),
        lambda s: s == "GONE", "dataset group deletion", budget_s)


def _drop_bucket(s3, bucket):
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _object_keys(s3, bucket, prefix):
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix)
    return sorted(o["Key"] for page in pages for o in page.get("Contents", []))


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A dataset export naming a KMS key that does not exist is refused and writes nothing; the
    same export naming the check's own key writes the users put, each object under that key.

    Reference: https://docs.aws.amazon.com/personalize/latest/dg/granting-personalize-key-access.html
    """
    personalize = ctx.client("personalize")
    events = ctx.client("personalize-events")
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    key = kms.create_key(
        Description=f"sim2real {CHECK}",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
        Policy=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Sid": "AccountAdministers", "Effect": "Allow",
                 "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
                 "Action": "kms:*", "Resource": "*"},
                {"Sid": "PersonalizeUsesKey", "Effect": "Allow",
                 "Principal": {"Service": "personalize.amazonaws.com"},
                 "Action": _KEY_ACTIONS, "Resource": "*",
                 "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}},
            ],
        }),
    )["KeyMetadata"]
    ctx.on_cleanup(lambda k=key["KeyId"]: _retire_key(kms, k))
    key_arn = key["Arn"]
    assert re.fullmatch(rf"arn:{partition}:kms:{re.escape(ctx.region)}:{ctx.account}"
                        rf":key/{re.escape(key['KeyId'])}", key_arn), (
        f"CreateKey returned an ARN of an unexpected form: {key_arn!r}")

    bucket = ctx.unique_name("sim2real-xsvc-pkex-").lower()[:63].rstrip("-")
    if ctx.region == "us-east-1":  # S3 refuses a us-east-1 LocationConstraint
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [
        {"Key": "sim2real", "Value": CHECK}]})
    bucket_arns = [f"arn:{partition}:s3:::{bucket}", f"arn:{partition}:s3:::{bucket}/*"]
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "PersonalizeWritesExports", "Effect": "Allow",
            "Principal": {"Service": "personalize.amazonaws.com"},
            "Action": ["s3:PutObject", "s3:ListBucket"], "Resource": bucket_arns,
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }))

    role_name = ctx.unique_name("sim2real-xsvc-pkex-")[:64]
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
    iam.put_role_policy(RoleName=role_name, PolicyName="export-with-key", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:PutObject", "s3:ListBucket"],
             "Resource": bucket_arns},
            {"Effect": "Allow", "Action": _KEY_ACTIONS, "Resource": key_arn},
        ],
    }))
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role_policy(
        RoleName=n, PolicyName="export-with-key"), "NoSuchEntity"))

    group_arn = personalize.create_dataset_group(
        name=ctx.unique_name("sim2real-xsvc-pkex-"),
        tags=[{"tagKey": "sim2real", "tagValue": CHECK}])["datasetGroupArn"]
    ctx.on_cleanup(lambda g=group_arn: _drop_group(personalize, g, 300.0))
    assert re.fullmatch(rf"arn:{partition}:personalize:{re.escape(ctx.region)}:{ctx.account}"
                        r":dataset-group/sim2real-xsvc-pkex-.+", group_arn), (
        f"CreateDatasetGroup returned an ARN of an unexpected form: {group_arn!r}")
    status = _wait(lambda: personalize.describe_dataset_group(
        datasetGroupArn=group_arn)["datasetGroup"]["status"],
        lambda s: s in ("ACTIVE", "CREATE FAILED"), "dataset group creation", 300.0)
    assert status == "ACTIVE", f"dataset group ended {status!r}, not ACTIVE"

    schema_arn = personalize.create_schema(
        name=ctx.unique_name("sim2real-xsvc-pkex-"),
        schema=json.dumps({
            "type": "record", "name": "Users",
            "namespace": "com.amazonaws.personalize.schema",
            "fields": [{"name": "USER_ID", "type": "string"},
                       {"name": "REGION_CODE", "type": "string", "categorical": True}],
            "version": "1.0",
        }))["schemaArn"]
    ctx.on_cleanup(_teardown(lambda a=schema_arn: personalize.delete_schema(schemaArn=a),
                             "ResourceNotFoundException"))

    dataset_arn = personalize.create_dataset(
        name=ctx.unique_name("sim2real-xsvc-pkex-"), schemaArn=schema_arn,
        datasetGroupArn=group_arn, datasetType="Users",
        tags=[{"tagKey": "sim2real", "tagValue": CHECK}])["datasetArn"]
    ctx.on_cleanup(lambda d=dataset_arn: _drop_dataset(personalize, d, 600.0))
    assert dataset_arn == f"{group_arn.replace(':dataset-group/', ':dataset/')}/USERS", (
        f"CreateDataset returned {dataset_arn!r}, not the group's USERS dataset")
    status = _wait(lambda: personalize.describe_dataset(
        datasetArn=dataset_arn)["dataset"]["status"],
        lambda s: s in ("ACTIVE", "CREATE FAILED"), "dataset creation", 300.0)
    assert status == "ACTIVE", f"dataset ended {status!r}, not ACTIVE"

    events.put_users(datasetArn=dataset_arn, users=[
        {"userId": uid, "properties": json.dumps({"regionCode": code})}
        for uid, code in _USERS.items()])

    job_name = ctx.unique_name("sim2real-xsvc-pkex-")[:63]
    path = f"s3://{bucket}/export/"
    unknown_key_arn = f"arn:{partition}:kms:{ctx.region}:{ctx.account}:key/{uuid.uuid4()}"

    def export(kms_key_arn):
        return personalize.create_dataset_export_job(
            jobName=job_name, datasetArn=dataset_arn, ingestionMode="PUT", roleArn=role_arn,
            jobOutput={"s3DataDestination": {"path": path, "kmsKeyArn": kms_key_arn}},
            tags=[{"tagKey": "sim2real", "tagValue": CHECK}])

    # Records put moments ago reach the export path within minutes, and a new role reaches the
    # service after a short delay; until then the export is refused for those, not graded here.
    not_ready = {("InvalidInputException", _NO_PUT_DATA), ("InvalidInputException", _NO_S3_WRITE)}
    deadline = time.monotonic() + _budget(ctx, 870.0)
    pause = 2.0
    for _ in range(25):
        got = _refusal(lambda: export(unknown_key_arn))
        if got not in not_ready or time.monotonic() > deadline:
            break
        time.sleep(pause)
        pause = min(60.0, pause * 1.5)
    assert got == ("InvalidInputException", _UNKNOWN_KEY), (
        f"an export naming a KMS key that does not exist was refused with {got!r}")

    listed = {j["jobName"] for j in personalize.list_dataset_export_jobs(
        datasetArn=dataset_arn)["datasetExportJobs"]}
    assert job_name not in listed, f"the refused export job is listed: {sorted(listed)!r}"
    written = _object_keys(s3, bucket, "export/")
    assert written == [], f"the refused export wrote {written!r}"

    # The same readiness refusals may still answer the control while the data settles.
    job_arn, err, pause = None, None, 2.0
    deadline = time.monotonic() + _budget(ctx, 960.0)
    for _ in range(25):
        try:
            job_arn = export(key_arn)["datasetExportJobArn"]
            break
        except ClientError as exc:
            err = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            if err not in not_ready or time.monotonic() > deadline:
                raise
            time.sleep(pause)
            pause = min(60.0, pause * 1.5)
    assert job_arn is not None, f"the export under the check's own key was refused: {err!r}"
    assert re.fullmatch(rf"arn:{partition}:personalize:{re.escape(ctx.region)}:{ctx.account}"
                        rf":dataset-export-job/{re.escape(job_name)}", job_arn), (
        f"CreateDatasetExportJob returned an ARN of an unexpected form: {job_arn!r}")

    job = _wait(lambda: personalize.describe_dataset_export_job(
        datasetExportJobArn=job_arn)["datasetExportJob"],
        lambda j: j["status"] in ("ACTIVE", "CREATE FAILED"), "export job", _budget(ctx, 900.0))
    assert job["status"] == "ACTIVE", (
        f"export job ended {job['status']!r}: {job.get('failureReason')!r}")
    assert job["jobOutput"]["s3DataDestination"] == {"path": path, "kmsKeyArn": key_arn}, (
        f"export job describes its destination as {job['jobOutput']!r}")

    exported = {}
    for obj_key in _object_keys(s3, bucket, "export/"):
        head = s3.head_object(Bucket=bucket, Key=obj_key)
        sse = (head.get("ServerSideEncryption"), head.get("SSEKMSKeyId") == key_arn)
        assert sse == ("aws:kms", True), (
            f"{obj_key!r} is stored with {sse[0]!r}, under the requested key: {sse[1]!r}")
        body = s3.get_object(Bucket=bucket, Key=obj_key)["Body"].read().decode("utf-8")
        for row in csv.DictReader(io.StringIO(body)):
            if "USER_ID" in row:
                exported[row["USER_ID"]] = row.get("REGION_CODE")
    assert exported == _USERS, (
        f"the export holds users {exported!r}, expected {_USERS!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
