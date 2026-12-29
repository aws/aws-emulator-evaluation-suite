"""dataset-import-job-without-dataset-arn-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dataset-import-job-without-dataset-arn-rejected"
GROUP = "validation"
SERVICES = ["personalize", "s3"]

_SCHEMA = {
    "type": "record",
    "name": "Interactions",
    "namespace": "com.amazonaws.personalize.schema",
    "fields": [
        {"name": "USER_ID", "type": "string"},
        {"name": "ITEM_ID", "type": "string"},
        {"name": "TIMESTAMP", "type": "long"},
    ],
    "version": "1.0",
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an acceptance raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted, but it should be refused: {answer!r}")


def _deadline(ctx, want_s: float) -> float:
    left = ctx.time_left()
    cap = want_s if left is None else max(5.0, min(want_s, left - 120.0))
    return time.monotonic() + cap


def _wait_active(ctx, describe, key: str, label: str) -> None:
    end = _deadline(ctx, 300.0)
    while True:
        status = describe()[key]["status"]
        if status == "ACTIVE":
            return
        if status == "CREATE FAILED":
            raise AssertionError(f"{label} reached CREATE FAILED")
        if time.monotonic() > end:
            raise AssertionError(f"{label} still {status!r} at the deadline")
        time.sleep(2)


def _delete_then_gone(delete, describe, label: str) -> None:
    """Delete, then poll the describe until it answers ResourceNotFoundException."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    end = time.monotonic() + 240.0
    pause = 2.0
    while True:
        try:
            describe()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError(f"{label} still present after its delete")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """CreateDatasetImportJob without datasetArn is refused with ValidationException before any
    dataset lookup the complete request reaches, and again once a real dataset and S3 source exist.

    Reference: https://docs.aws.amazon.com/personalize/latest/dg/API_CreateDatasetImportJob.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    personalize = ctx.client("personalize")
    unchecked = ctx.client("personalize", config=Config(parameter_validation=False))

    bucket = ctx.unique_name("sim2real-xsvc-imp-").lower()
    create_args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_teardown(lambda b=bucket: s3.delete_bucket(Bucket=b), "NoSuchBucket"))
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_bucket(s3, b), "NoSuchBucket"))
    s3.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    csv_key = "interactions/rows.csv"
    rows = "USER_ID,ITEM_ID,TIMESTAMP\nu1,i1,1700000000\nu2,i2,1700000060\n"
    s3.put_object(Bucket=bucket, Key=csv_key, Body=rows.encode())
    location = f"s3://{bucket}/{csv_key}"

    role_name = ctx.unique_name("sim2real-xsvc-imp-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "personalize.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role_name: iam.delete_role(RoleName=r), "NoSuchEntity"))
    partition = role_arn.split(":")[1]
    read_source = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:ListBucket"],
                "Resource": [f"arn:{partition}:s3:::{bucket}", f"arn:{partition}:s3:::{bucket}/*"],
            }
        ],
    }
    iam.put_role_policy(
        RoleName=role_name, PolicyName="read-source", PolicyDocument=json.dumps(read_source)
    )
    ctx.on_cleanup(
        _teardown(
            lambda r=role_name: iam.delete_role_policy(RoleName=r, PolicyName="read-source"),
            "NoSuchEntity",
        )
    )

    # Against a dataset that does not exist: the absent member is refused before the lookup,
    # and the complete request is refused only by the lookup.
    ghost_arn = (
        f"arn:{partition}:personalize:{ctx.region}:{ctx.account}:dataset/"
        f"{ctx.unique_name('sim2real-xsvc-nogroup-')}/INTERACTIONS"
    )
    expected_absent = (
        "ValidationException",
        "1 validation error detected: Value at 'datasetArn' failed to satisfy constraint: "
        "Member must not be null",
    )
    ghost_absent = _refusal(
        lambda: unchecked.create_dataset_import_job(
            jobName=ctx.unique_name("sim2real-xsvc-imp-a-"),
            dataSource={"dataLocation": location},
            roleArn=role_arn,
        )
    )
    assert ghost_absent == expected_absent, (
        f"a request with no datasetArn gave {ghost_absent!r}, expected {expected_absent!r}"
    )
    ghost_full = _refusal(
        lambda: personalize.create_dataset_import_job(
            jobName=ctx.unique_name("sim2real-xsvc-imp-b-"),
            datasetArn=ghost_arn,
            dataSource={"dataLocation": location},
            roleArn=role_arn,
        )
    )
    expected_ghost = ("ResourceNotFoundException", f"The given dataset does not exist: {ghost_arn}")
    assert ghost_full == expected_ghost, (
        f"the complete request on a missing dataset gave {ghost_full!r}, "
        f"expected {expected_ghost!r}"
    )

    group_name = ctx.unique_name("sim2real-xsvc-imp-dsg-")
    group_arn = personalize.create_dataset_group(
        name=group_name, tags=[{"tagKey": "sim2real", "tagValue": CHECK}]
    )["datasetGroupArn"]
    ctx.on_cleanup(
        lambda a=group_arn: _delete_then_gone(
            lambda: personalize.delete_dataset_group(datasetGroupArn=a),
            lambda: personalize.describe_dataset_group(datasetGroupArn=a),
            "dataset group",
        )
    )
    schema_arn = personalize.create_schema(
        name=ctx.unique_name("sim2real-xsvc-imp-sch-"), schema=json.dumps(_SCHEMA)
    )["schemaArn"]
    ctx.on_cleanup(
        _teardown(
            lambda a=schema_arn: personalize.delete_schema(schemaArn=a),
            "ResourceNotFoundException",
        )
    )
    _wait_active(
        ctx,
        lambda: personalize.describe_dataset_group(datasetGroupArn=group_arn),
        "datasetGroup",
        "dataset group",
    )
    dataset_arn = personalize.create_dataset(
        name=ctx.unique_name("sim2real-xsvc-imp-ds-"),
        schemaArn=schema_arn,
        datasetGroupArn=group_arn,
        datasetType="Interactions",
        tags=[{"tagKey": "sim2real", "tagValue": CHECK}],
    )["datasetArn"]
    ctx.on_cleanup(
        lambda a=dataset_arn: _delete_then_gone(
            lambda: personalize.delete_dataset(datasetArn=a),
            lambda: personalize.describe_dataset(datasetArn=a),
            "dataset",
        )
    )
    _wait_active(
        ctx, lambda: personalize.describe_dataset(datasetArn=dataset_arn), "dataset", "dataset"
    )

    # The real dataset and its S3 source are in place; the request still omits datasetArn.
    held = s3.get_object(Bucket=bucket, Key=csv_key)["Body"].read().decode()
    assert held == rows, f"the S3 source object reads back as {held!r}"
    live_absent = _refusal(
        lambda: unchecked.create_dataset_import_job(
            jobName=ctx.unique_name("sim2real-xsvc-imp-c-"),
            dataSource={"dataLocation": location},
            roleArn=role_arn,
            tags=[{"tagKey": "sim2real", "tagValue": CHECK}],
        )
    )
    assert live_absent == expected_absent, (
        f"with a live dataset, no datasetArn gave {live_absent!r}, expected {expected_absent!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
