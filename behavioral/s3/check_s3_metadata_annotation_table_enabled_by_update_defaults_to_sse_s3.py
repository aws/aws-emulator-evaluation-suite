"""s3-metadata-annotation-table-enabled-by-update-defaults-to-sse-s3."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-metadata-annotation-table-enabled-by-update-defaults-to-sse-s3"
GROUP = "metadata-tables"
SERVICES = ["s3"]


def _metadata(s3, bucket: str) -> dict:
    got = s3.get_bucket_metadata_configuration(Bucket=bucket)
    return got["GetBucketMetadataConfigurationResult"]["MetadataConfigurationResult"]


def _poll(read, done, what: str, budget_s: float):
    """Call ``read`` until ``done(value)``; raise naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached after {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _annotation_created(annotation: dict) -> bool:
    assert annotation.get("TableStatus") != "FAILED", f"annotation table failed: {annotation!r}"
    return bool(annotation.get("TableArn"))


def _encryption(tables, table_bucket: str, namespace: str, name: str, budget_s: float) -> dict:
    """The table's encryption from S3 Tables, once the table is readable there."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            return tables.get_table_encryption(
                tableBucketARN=table_bucket, namespace=namespace, name=name
            )["encryptionConfiguration"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException" or time.monotonic() > deadline:
                raise
        time.sleep(2)


def _make_role(ctx, iam, bucket: str) -> str:
    """A role S3 Metadata may assume for this bucket only, reading its annotations."""
    name = ctx.unique_name("sim2real-annot-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "metadata.s3.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {
                "StringEquals": {"aws:SourceAccount": ctx.account},
                "ArnLike": {"aws:SourceArn": f"arn:aws:s3:::{bucket}"},
            },
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, name))
    reads = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["s3:GetObjectAnnotation", "s3:GetObjectVersionAnnotation"],
             "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:ListBucketVersions"],
             "Resource": f"arn:aws:s3:::{bucket}"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="annotation-reads", PolicyDocument=json.dumps(reads))
    return arn


def _drop_role(iam, name: str) -> None:
    try:
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _enable_annotation(s3, bucket: str, role_arn: str, budget_s: float) -> None:
    """Enable the annotation table, retrying while the new role is not yet assumable."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    for _ in range(10):
        try:
            s3.update_bucket_metadata_annotation_table_configuration(
                Bucket=bucket,
                AnnotationTableConfiguration={"ConfigurationState": "ENABLED", "Role": role_arn},
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequest" or time.monotonic() + pause > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    raise AssertionError("the annotation table update was still refused after 10 attempts")


def _drop_namespace(tables, table_bucket: str, namespace: str) -> None:
    """Remove the bucket's tables and namespace, which outlive the metadata configuration."""
    try:
        names = [
            t["name"]
            for page in tables.get_paginator("list_tables").paginate(
                tableBucketARN=table_bucket, namespace=namespace
            )
            for t in page["tables"]
        ]
        for name in names:
            tables.delete_table(tableBucketARN=table_bucket, namespace=namespace, name=name)
        tables.delete_namespace(tableBucketARN=table_bucket, namespace=namespace)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _drop_configuration(s3, bucket: str) -> None:
    try:
        s3.delete_bucket_metadata_configuration(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("MetadataConfigurationNotFound", "NoSuchBucket"):
            raise


def _drop_bucket(s3, bucket: str) -> None:
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An annotation table enabled through an update that names no encryption is created with
    SSE-S3: S3 Tables reports the table's sseAlgorithm as AES256, like the journal table's.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/metadata-tables-enable-disable-annotation-tables.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    tables = ctx.client("s3tables")
    bucket = ctx.unique_name("sim2real-annotsse-")

    role_arn = _make_role(ctx, iam, bucket)
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.create_bucket_metadata_configuration(
        Bucket=bucket,
        MetadataConfiguration={
            "JournalTableConfiguration": {"RecordExpiration": {"Expiration": "DISABLED"}}
        },
    )
    destination = _metadata(s3, bucket)["DestinationResult"]
    table_bucket, namespace = destination["TableBucketArn"], destination["TableNamespace"]
    ctx.on_cleanup(lambda: _drop_namespace(tables, table_bucket, namespace))
    ctx.on_cleanup(lambda: _drop_configuration(s3, bucket))
    assert destination["TableBucketType"] == "aws", (
        f"metadata destination type {destination['TableBucketType']!r}, expected 'aws'"
    )

    budget = max(30.0, min(300.0, ctx.time_left() / 4))
    # Annotation updates are refused while the journal table is still CREATING.
    _poll(lambda: _metadata(s3, bucket)["JournalTableConfigurationResult"],
          lambda j: j["TableStatus"] == "ACTIVE", "journal table ACTIVE", budget)

    _enable_annotation(s3, bucket, role_arn, budget)
    annotation = _poll(
        lambda: _metadata(s3, bucket).get("AnnotationTableConfigurationResult") or {},
        _annotation_created, "annotation table created", budget,
    )
    assert annotation["ConfigurationState"] == "ENABLED", (
        f"annotation ConfigurationState {annotation['ConfigurationState']!r}, expected ENABLED"
    )
    assert annotation["Role"] == role_arn, "the annotation table does not report the role it was given"

    journal = _metadata(s3, bucket)["JournalTableConfigurationResult"]
    for label, name in (("annotation", annotation["TableName"]), ("journal", journal["TableName"])):
        enc = _encryption(tables, table_bucket, namespace, name, budget)
        assert enc["sseAlgorithm"] == "AES256", (
            f"the {label} table's encryption is {enc!r}, expected sseAlgorithm AES256 (SSE-S3)"
        )
        assert "kmsKeyArn" not in enc, f"the {label} table names a KMS key under SSE-S3: {enc!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
