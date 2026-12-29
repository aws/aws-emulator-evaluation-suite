"""encrypted-group-put-export-rejected-until-users-are-put."""
from __future__ import annotations

import csv
import io
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "encrypted-group-put-export-rejected-until-users-are-put"
GROUP = "encryption"
SERVICES = ["kms", "personalize", "personalize-events", "s3"]

_SETUP_WAIT_S = 300.0
_VISIBLE_WAIT_S = 1200.0
_EXPORT_WAIT_S = 1200.0
_NO_PUT_DATA = (
    "No data found in datasets for ingestionMode: PUT. If you have recently imported the data, "
    "please wait up to 15 minutes before trying to Export"
)
# Exporting from a group encrypted with a customer key also needs GenerateDataKeyWithoutPlaintext.
_KEY_OPS = [
    "kms:Decrypt", "kms:GenerateDataKey", "kms:GenerateDataKeyWithoutPlaintext",
    "kms:DescribeKey", "kms:CreateGrant", "kms:ListGrants",
]
_USERS_SCHEMA = json.dumps({
    "type": "record",
    "name": "Users",
    "namespace": "com.amazonaws.personalize.schema",
    "fields": [
        {"name": "USER_ID", "type": "string"},
        {"name": "PLAN", "type": "string", "categorical": True},
    ],
    "version": "1.0",
})
_WRITTEN = {"reader-a": "basic", "reader-b": "premium", "reader-c": "basic"}


def _teardown(undo, *not_found):
    """A cleanup that raises on any failure but the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, want_s):
    left = ctx.time_left()
    return want_s if left is None else max(30.0, min(want_s, left - 120.0))


def _settle(read, ok, *, budget_s, what):
    """Read until ``ok(value)``, backing off to 2 s between reads; raise after ``budget_s``."""
    stop = time.monotonic() + budget_s
    pause = 0.5
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what}: last read {value!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 2, 2.0)


def _status_of(describe, key):
    body = describe()[key]
    if body["status"] == "CREATE FAILED":
        raise AssertionError(f"{key} CREATE FAILED: {body.get('failureReason')!r}")
    return body["status"]


def _removed(delete, describe, budget_s, what):
    """Run ``delete`` and wait until ``describe`` answers ResourceNotFoundException."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise

    def still_there():
        try:
            describe()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return False
            raise
        return True

    _settle(still_there, lambda v: not v, budget_s=budget_s, what=f"{what} deletion")


def _empty_bucket(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})


def _exported_rows(s3, bucket, prefix):
    rows = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            if not obj["Key"].endswith(".csv"):
                continue
            text = s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read().decode("utf-8")
            rows += list(csv.DictReader(io.StringIO(text)))
    return rows


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A PUT export of a customer-key encrypted Users dataset is refused (InvalidInputException) until
    PutUsers writes to it; then the same export succeeds and its CSV holds each user's PLAN.

    Reference: https://docs.aws.amazon.com/personalize/latest/dg/granting-personalize-key-access.html
    Reference: https://docs.aws.amazon.com/personalize/latest/dg/export-data.html
    """
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    pz = ctx.client("personalize")
    events = ctx.client("personalize-events")
    setup_s = _budget(ctx, _SETUP_WAIT_S)
    stem = ctx.unique_name("sim2real-xsvc-pzexp-")[:40]
    tags_pz = [{"tagKey": "sim2real", "tagValue": CHECK}]

    key = kms.create_key(
        Description="sim2real-xsvc key for an exported dataset group",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
        Policy=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Sid": "AccountRoot", "Effect": "Allow",
             "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}, "Action": "kms:*", "Resource": "*"},
            {"Sid": "PersonalizeService", "Effect": "Allow",
             "Principal": {"Service": "personalize.amazonaws.com"}, "Action": _KEY_OPS, "Resource": "*"},
        ]}),
    )["KeyMetadata"]
    ctx.on_cleanup(_teardown(
        lambda k=key["KeyId"]: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7),
        "NotFoundException",
    ))
    key_arn = key["Arn"]

    bucket = stem.lower()
    where = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        where["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**where)
    ctx.on_cleanup(_teardown(lambda b=bucket: s3.delete_bucket(Bucket=b), "NoSuchBucket"))
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    bucket_arn = f"arn:aws:s3:::{bucket}"
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": [{
        "Sid": "PersonalizeWritesExports", "Effect": "Allow",
        "Principal": {"Service": "personalize.amazonaws.com"},
        "Action": ["s3:PutObject", "s3:ListBucket", "s3:GetObject"],
        "Resource": [bucket_arn, f"{bucket_arn}/*"],
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}))

    role_name = f"{stem}-role"
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "personalize.amazonaws.com"},
             "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role_name: iam.delete_role(RoleName=r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="key-and-bucket", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": _KEY_OPS, "Resource": key_arn},
            {"Effect": "Allow", "Action": ["s3:PutObject", "s3:ListBucket", "s3:GetObject"],
             "Resource": [bucket_arn, f"{bucket_arn}/*"]},
        ]}))
    ctx.on_cleanup(_teardown(
        lambda r=role_name: iam.delete_role_policy(RoleName=r, PolicyName="key-and-bucket"), "NoSuchEntity",
    ))

    group_name = f"{stem}-dg"
    group_arn = f"arn:aws:personalize:{ctx.region}:{ctx.account}:dataset-group/{group_name}"
    ctx.on_cleanup(lambda a=group_arn: _removed(
        lambda: pz.delete_dataset_group(datasetGroupArn=a),
        lambda: pz.describe_dataset_group(datasetGroupArn=a), setup_s, "dataset group"))
    # fixed-wait: the service checks the role's key permissions after the create returns, so the
    # role policy is given time to propagate first; no read can show that it has.
    time.sleep(15)
    # A role still propagating is refused with InvalidInputException; only that is retried, a
    # bounded number of times with backoff.
    pause = 2.0
    for attempt in range(8):
        try:
            pz.create_dataset_group(name=group_name, kmsKeyArn=key_arn, roleArn=role_arn, tags=tags_pz)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    _settle(lambda: _status_of(lambda: pz.describe_dataset_group(datasetGroupArn=group_arn), "datasetGroup"),
            lambda s: s == "ACTIVE", budget_s=setup_s, what="dataset group ACTIVE")
    group = pz.describe_dataset_group(datasetGroupArn=group_arn)["datasetGroup"]
    encryption = {k: group.get(k) for k in ("kmsKeyArn", "roleArn")}
    assert encryption == {"kmsKeyArn": key_arn, "roleArn": role_arn}, (
        f"the exported dataset group describes its encryption as {encryption!r}"
    )

    schema_arn = pz.create_schema(name=f"{stem}-users", schema=_USERS_SCHEMA)["schemaArn"]
    ctx.on_cleanup(_teardown(lambda a=schema_arn: pz.delete_schema(schemaArn=a), "ResourceNotFoundException"))
    dataset_arn = pz.create_dataset(
        name=f"{stem}-users", datasetGroupArn=group_arn, schemaArn=schema_arn,
        datasetType="Users", tags=tags_pz,
    )["datasetArn"]
    ctx.on_cleanup(lambda a=dataset_arn: _removed(
        lambda: pz.delete_dataset(datasetArn=a),
        lambda: pz.describe_dataset(datasetArn=a), setup_s, "dataset"))
    _settle(lambda: _status_of(lambda: pz.describe_dataset(datasetArn=dataset_arn), "dataset"),
            lambda s: s == "ACTIVE", budget_s=setup_s, what="users dataset ACTIVE")

    prefix = "users-export/"
    job_name = f"{stem}-export"

    def export():
        return pz.create_dataset_export_job(
            jobName=job_name, datasetArn=dataset_arn, roleArn=role_arn, ingestionMode="PUT",
            jobOutput={"s3DataDestination": {"path": f"s3://{bucket}/{prefix}"}}, tags=tags_pz,
        )["datasetExportJobArn"]

    try:
        accepted = export()
    except ClientError as exc:
        refused = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"an export of a dataset with nothing put was accepted: {accepted!r}")
    assert refused == ("InvalidInputException", _NO_PUT_DATA), (
        f"exporting PUT data before any was written was refused with {refused!r}"
    )
    listed = pz.list_dataset_export_jobs(datasetArn=dataset_arn)["datasetExportJobs"]
    assert listed == [], f"the refused export left {len(listed)} export job(s) on the dataset"

    events.put_users(datasetArn=dataset_arn, users=[
        {"userId": uid, "properties": json.dumps({"plan": plan})} for uid, plan in _WRITTEN.items()
    ])

    job_arn = None
    stop = time.monotonic() + _budget(ctx, _VISIBLE_WAIT_S)
    pause = 2.0
    for _ in range(30):
        # Data written by PutUsers reaches the export path only after a delay the service names in
        # its refusal; the create is retried on that refusal alone.
        try:
            job_arn = export()
            break
        except ClientError as exc:
            if (exc.response["Error"]["Code"], exc.response["Error"]["Message"]) != (
                    "InvalidInputException", _NO_PUT_DATA):
                raise
        if time.monotonic() > stop:
            break
        # The refusal asks for minutes, so the retries back off to keep the creates few.
        time.sleep(pause)
        pause = min(pause * 2, 60.0)
    assert job_arn, "the export was still refused for want of PUT data when the wait ran out"

    _settle(lambda: _status_of(lambda: pz.describe_dataset_export_job(datasetExportJobArn=job_arn),
                               "datasetExportJob"),
            lambda s: s == "ACTIVE", budget_s=_budget(ctx, _EXPORT_WAIT_S), what="export job ACTIVE")
    job = pz.describe_dataset_export_job(datasetExportJobArn=job_arn)["datasetExportJob"]
    assert (job["ingestionMode"], job["jobOutput"]["s3DataDestination"]["path"]) == (
        "PUT", f"s3://{bucket}/{prefix}"), f"the export job describes as {job!r}"

    rows = _exported_rows(s3, bucket, prefix)
    exported = {r.get("USER_ID"): r.get("PLAN") for r in rows}
    assert exported == _WRITTEN, f"exported users {exported!r} from {len(rows)} row(s), expected {_WRITTEN!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
