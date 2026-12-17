"""update-destination-iceberg-catalog-arn-not-in-catalog-form-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-destination-iceberg-catalog-arn-not-in-catalog-form-rejected"
GROUP = "iceberg-destination"
SERVICES = ["firehose"]

_NEW_HINTS = {"SizeInMBs": 2, "IntervalInSeconds": 120}
_PATTERN_MESSAGE = (
    "1 validation error detected: Value at "
    "'icebergDestinationUpdate.catalogConfiguration.catalogARN' failed to satisfy constraint: "
    "Member must satisfy regular expression pattern: "
    "arn:.*:glue:.*:\\d{12}:catalog(?:(/[a-z0-9_-]+){1,2})?"
)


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


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the update to be refused, but it was accepted: {result!r}")


def _purge(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})


def _warehouse_bucket(ctx) -> str:
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-fhice-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def _drop() -> None:
        _purge(s3, bucket)
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_teardown(_drop, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _iceberg_table(ctx, bucket: str) -> tuple[str, str]:
    """A Glue database and an Iceberg-typed table registered under the check's bucket."""
    glue = ctx.client("glue")
    database = ctx.unique_name("sim2real_fhice_db_").replace("-", "_")
    table = "events"
    glue.create_database(
        DatabaseInput={"Name": database, "Description": "sim2real iceberg destination"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))
    glue.create_table(
        DatabaseName=database,
        TableInput={
            "Name": table,
            "TableType": "EXTERNAL_TABLE",
            "Parameters": {"table_type": "ICEBERG"},
            "StorageDescriptor": {
                "Columns": [{"Name": "id", "Type": "string"}, {"Name": "body", "Type": "string"}],
                "Location": f"s3://{bucket}/warehouse/{table}/",
            },
        },
    )
    ctx.on_cleanup(_teardown(
        lambda: glue.delete_table(DatabaseName=database, Name=table), "EntityNotFoundException"
    ))
    return database, table


def _role(ctx, bucket: str, database: str, table: str) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-fhice-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "firehose.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    glue_base = f"arn:aws:glue:{ctx.region}:{ctx.account}"
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:AbortMultipartUpload", "s3:DeleteObject", "s3:GetBucketLocation",
                           "s3:GetObject", "s3:ListBucket", "s3:ListBucketMultipartUploads",
                           "s3:PutObject"],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            },
            {
                "Effect": "Allow",
                "Action": ["glue:GetDatabase", "glue:GetTable", "glue:GetTableVersion",
                           "glue:GetTableVersions", "glue:UpdateTable"],
                "Resource": [f"{glue_base}:catalog", f"{glue_base}:database/{database}",
                             f"{glue_base}:table/{database}/{table}"],
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="iceberg", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="iceberg"), "NoSuchEntity"
    ))
    return arn


def _delete_and_wait(firehose, name: str) -> None:
    firehose.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        try:
            firehose.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"delivery stream {name!r} still described 240 s after its delete")


def _settled(firehose, name: str) -> dict:
    """The stream description once it is ACTIVE again."""
    deadline = time.monotonic() + 300
    while True:
        desc = firehose.describe_delivery_stream(DeliveryStreamName=name)["DeliveryStreamDescription"]
        status = desc["DeliveryStreamStatus"]
        if status == "ACTIVE":
            return desc
        assert status in ("CREATING", "UPDATING"), f"stream {name!r} reached {status!r}"
        assert time.monotonic() < deadline, f"stream {name!r} still {status!r} after 300 s"
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateDestination refuses an Iceberg CatalogARN naming a Glue database rather than the
    catalog and applies none of that update; the same update with the catalog-form ARN applies.

    Reference: https://docs.aws.amazon.com/firehose/latest/APIReference/API_CatalogConfiguration.html
    """
    firehose = ctx.client("firehose")
    bucket = _warehouse_bucket(ctx)
    database, table = _iceberg_table(ctx, bucket)
    role_arn = _role(ctx, bucket, database, table)
    catalog_arn = f"arn:aws:glue:{ctx.region}:{ctx.account}:catalog"

    name = ctx.unique_name("sim2real-fhice-")
    ctx.on_cleanup(_teardown(lambda: _delete_and_wait(firehose, name), "ResourceNotFoundException"))
    config = {
        "RoleARN": role_arn,
        "CatalogConfiguration": {"CatalogARN": catalog_arn},
        "DestinationTableConfigurationList": [
            {"DestinationDatabaseName": database, "DestinationTableName": table}
        ],
        "S3Configuration": {
            "RoleARN": role_arn,
            "BucketARN": f"arn:aws:s3:::{bucket}",
            "ErrorOutputPrefix": "errors/",
        },
    }
    for attempt in range(10):
        try:
            firehose.create_delivery_stream(
                DeliveryStreamName=name,
                DeliveryStreamType="DirectPut",
                IcebergDestinationConfiguration=config,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            # A just-created role is refused until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidArgumentException" or attempt == 9:
                raise
            time.sleep(min(3 * (attempt + 1), 15))

    before = _settled(firehose, name)
    version = before["VersionId"]
    destination_id = before["Destinations"][0]["DestinationId"]
    reported = before["Destinations"][0]["IcebergDestinationDescription"]
    original_hints = reported["BufferingHints"]
    assert original_hints != _NEW_HINTS, (
        f"the new stream already buffers with {original_hints!r}; the update would change nothing"
    )
    assert reported["CatalogConfiguration"]["CatalogARN"] == catalog_arn, (
        f"the new stream reports CatalogARN {reported['CatalogConfiguration']['CatalogARN']!r}, "
        f"expected the catalog-form ARN it was created with"
    )

    database_arn = f"arn:aws:glue:{ctx.region}:{ctx.account}:database/{database}"
    code, message = _refused(lambda: firehose.update_destination(
        DeliveryStreamName=name,
        CurrentDeliveryStreamVersionId=version,
        DestinationId=destination_id,
        IcebergDestinationUpdate={
            "CatalogConfiguration": {"CatalogARN": database_arn},
            "BufferingHints": _NEW_HINTS,
        },
    ))
    assert (code, message) == ("ValidationException", _PATTERN_MESSAGE), (
        f"a database-form CatalogARN on UpdateDestination was refused with {code!r}: {message!r}"
    )

    after = _settled(firehose, name)
    kept = after["Destinations"][0]["IcebergDestinationDescription"]["CatalogConfiguration"]
    assert after["VersionId"] == version, (
        f"the refused update moved VersionId from {version!r} to {after['VersionId']!r}"
    )
    assert kept["CatalogARN"] == catalog_arn, (
        f"the refused update changed the stored CatalogARN to a value of length "
        f"{len(kept['CatalogARN'])}, expected the original catalog-form ARN"
    )
    hints = after["Destinations"][0]["IcebergDestinationDescription"]["BufferingHints"]
    assert hints == original_hints, (
        f"the refused update still applied its BufferingHints: {hints!r}, expected "
        f"{original_hints!r}"
    )

    # Control: the same update carrying the catalog-form ARN is accepted and applied.
    firehose.update_destination(
        DeliveryStreamName=name,
        CurrentDeliveryStreamVersionId=version,
        DestinationId=destination_id,
        IcebergDestinationUpdate={
            "CatalogConfiguration": {"CatalogARN": catalog_arn},
            "BufferingHints": _NEW_HINTS,
        },
    )
    want = str(int(version) + 1)
    deadline = time.monotonic() + 120
    updated = _settled(firehose, name)
    while updated["VersionId"] != want:
        assert time.monotonic() < deadline, (
            f"the accepted update left VersionId at {updated['VersionId']!r}, expected {want!r}"
        )
        time.sleep(2)
        updated = _settled(firehose, name)
    final = updated["Destinations"][0]["IcebergDestinationDescription"]
    assert final["BufferingHints"] == _NEW_HINTS, (
        f"the accepted update stored BufferingHints {final['BufferingHints']!r}, "
        f"expected {_NEW_HINTS!r}"
    )
    assert final["CatalogConfiguration"]["CatalogARN"] == catalog_arn, (
        "after the accepted update the stored CatalogARN is no longer the catalog-form ARN"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
