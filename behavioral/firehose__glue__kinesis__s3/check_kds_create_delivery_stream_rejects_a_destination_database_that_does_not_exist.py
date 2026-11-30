"""kds-create-delivery-stream-rejects-a-destination-database-that-does-not-exist."""

from __future__ import annotations

import json
import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kds-create-delivery-stream-rejects-a-destination-database-that-does-not-exist"
GROUP = "iceberg-destination-validation"
SERVICES = ["firehose", "glue", "s3"]


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _error(fn) -> tuple[str, str]:
    """The AWS error (code, message) fn() raises; raises AssertionError if the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _mint_bucket(ctx) -> str:
    """A fresh Iceberg sink bucket.

    The delete is registered before the emptier because on_cleanup is LIFO and a non-empty
    bucket cannot be deleted.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-kds-")

    def _delete() -> None:
        try:
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise RuntimeError(f"delete_bucket {bucket}: {exc}") from exc

    def _empty() -> None:
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
                batch = [{"Key": o["Key"]} for o in page.get("Contents", [])]
                if batch:
                    s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise RuntimeError(f"emptying {bucket}: {exc}") from exc

    ctx.on_cleanup(_delete)
    ctx.on_cleanup(_empty)
    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    return bucket


def _mint_role(ctx, bucket: str) -> str:
    """The role Firehose assumes; returns its ARN.

    It may read the stream, read and write the sink, and call the Glue Iceberg catalog actions.
    """
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-kds-")
    # LIFO: the role delete is registered first so it pops LAST, after its inline policy is gone.
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=role, PolicyName="firehose-iceberg"))
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow",
                       "Principal": {"Service": "firehose.amazonaws.com"},
                       "Action": "sts:AssumeRole"}]}))
    iam.put_role_policy(RoleName=role, PolicyName="firehose-iceberg", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:GetBucketLocation",
                        "s3:ListBucket", "s3:ListBucketMultipartUploads", "s3:AbortMultipartUpload"],
             "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
            {"Effect": "Allow",
             "Action": ["kinesis:DescribeStream", "kinesis:DescribeStreamSummary",
                        "kinesis:GetRecords", "kinesis:GetShardIterator", "kinesis:ListShards"],
             "Resource": "*"},
            {"Effect": "Allow",
             "Action": ["glue:GetTable", "glue:GetTableVersion", "glue:GetTableVersions",
                        "glue:GetDatabase", "glue:UpdateTable"],
             "Resource": "*"},
            {"Effect": "Allow", "Action": ["logs:PutLogEvents", "logs:CreateLogStream"],
             "Resource": "*"}]}))
    return iam.get_role(RoleName=role)["Role"]["Arn"]


def _mint_database(ctx) -> str:
    """A fresh Glue database; the underscore prefix keeps the name inside Glue's charset."""
    glue = ctx.client("glue")
    db = ctx.unique_name("sim2real_kds_")
    ctx.on_cleanup(lambda: glue.delete_database(Name=db))
    glue.create_database(DatabaseInput={"Name": db})
    return db


#: The table's three columns.
_COLUMNS = [{"Name": "id", "Type": "string"},
            {"Name": "data", "Type": "string"},
            {"Name": "timestamp", "Type": "timestamp"}]


def _mint_table(ctx, db: str, bucket: str, table: str, marker: str) -> str:
    """A Glue table under `db`, marked Iceberg by `marker`: "iceberg-input" (IcebergInput, mints
    real metadata), "table-type-parameter" (table_type=ICEBERG, only labels the row) or "none".
    """
    glue = ctx.client("glue")
    table_input = {"Name": table, "TableType": "EXTERNAL_TABLE",
                   "StorageDescriptor": {"Columns": list(_COLUMNS),
                                         "Location": f"s3://{bucket}/iceberg/{table}/"}}
    kwargs = {"DatabaseName": db, "TableInput": table_input}
    if marker == "iceberg-input":
        kwargs["OpenTableFormatInput"] = {"IcebergInput": {"MetadataOperation": "CREATE",
                                                          "Version": "2"}}
    elif marker == "table-type-parameter":
        table_input["Parameters"] = {"table_type": "ICEBERG", "format": "parquet"}
        table_input["StorageDescriptor"].update({
            "InputFormat": "org.apache.iceberg.mr.hive.HiveIcebergInputFormat",
            "OutputFormat": "org.apache.iceberg.mr.hive.HiveIcebergOutputFormat",
            "SerdeInfo": {"SerializationLibrary": "org.apache.iceberg.mr.hive.HiveIcebergSerDe"}})
    ctx.on_cleanup(lambda: glue.delete_table(DatabaseName=db, Name=table))
    glue.create_table(**kwargs)
    return table


def _iceberg_config(role_arn: str, bucket: str, db: str, table: str, catalog_arn: str,
                    **overrides) -> dict:
    """An IcebergDestinationConfiguration; BufferingHints is omitted so the service default applies
    unless `overrides` sets it.
    """
    config = {
        "RoleARN": role_arn,
        "CatalogConfiguration": {"CatalogARN": catalog_arn},
        "DestinationTableConfigurationList": [
            {"DestinationDatabaseName": db, "DestinationTableName": table}],
        "S3Configuration": {"RoleARN": role_arn, "BucketARN": f"arn:aws:s3:::{bucket}",
                            "ErrorOutputPrefix": "errors/"},
    }
    config.update(overrides)
    return config


def _catalog_arn(ctx) -> str:
    account = ctx.client("sts").get_caller_identity()["Account"]
    return f"arn:aws:glue:{ctx.region}:{account}:catalog"


def _register_ds_cleanup(ctx, name: str) -> None:
    """Register the delivery-stream teardown before the create, even one expected to fail, so an
    unexpectedly accepted create cannot leave a stream behind.
    """
    fh = ctx.client("firehose")

    def _net() -> None:
        try:
            fh.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise RuntimeError(f"delete_delivery_stream {name}: {exc}") from exc
            return
        deadline = time.monotonic() + 300.0
        while time.monotonic() < deadline:
            try:
                fh.describe_delivery_stream(DeliveryStreamName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                teardown_code = exc.response.get("Error", {}).get("Code", "")
                if teardown_code not in ("ResourceNotFoundException",):
                    raise RuntimeError(f"describe during teardown of {name}: {exc}") from exc
                return
            time.sleep(5.0)
        raise RuntimeError(f"delivery stream {name} still exists 300s after delete")

    ctx.on_cleanup(_net)


def _create_ds(ctx, **kwargs) -> dict:
    """create_delivery_stream, retried for a bounded time while a brand-new role propagates."""
    fh = ctx.client("firehose")
    deadline = time.monotonic() + 180.0
    while True:
        try:
            return fh.create_delivery_stream(**kwargs)
        except ClientError as exc:
            message = exc.response["Error"].get("Message", "")
            # A role created seconds earlier yields either message; any other
            # InvalidArgumentException is a real request error and is raised at once.
            transient = ("unable to assume role" in message
                         or "security token included in the request is invalid" in message)
            if transient and time.monotonic() < deadline:
                time.sleep(5.0)
                continue
            raise


def _wait_ds(ctx, name: str, *, timeout_s=420.0) -> dict:
    """DeliveryStreamDescription once the stream leaves CREATING, so CREATING_FAILED surfaces
    as a status rather than a timeout.
    """
    fh = ctx.client("firehose")
    return _poll(
        lambda: fh.describe_delivery_stream(
            DeliveryStreamName=name)["DeliveryStreamDescription"],
        lambda d: d["DeliveryStreamStatus"] != "CREATING",
        timeout_s=timeout_s, interval_s=5.0,
        description=f"delivery stream {name} left CREATING")


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDeliveryStream naming a Glue database that does not exist fails with the exact
    InvalidArgumentException (a glue:GetTable read with the caller's role) while the same call
    against a real database reaches ACTIVE; no database or stream is left behind.
    """
    bucket = _mint_bucket(ctx)
    role_arn = _mint_role(ctx, bucket)
    db = _mint_database(ctx)
    table = _mint_table(ctx, db, bucket, "present_table", "iceberg-input")
    catalog = _catalog_arn(ctx)
    fh = ctx.client("firehose")

    # Positive control first: the same call against the real database.
    control = ctx.unique_name("sim2real-kds-ctl-")
    _register_ds_cleanup(ctx, control)
    _create_ds(ctx, DeliveryStreamName=control, DeliveryStreamType="DirectPut",
               IcebergDestinationConfiguration=_iceberg_config(
                   role_arn, bucket, db, table, catalog))
    assert _wait_ds(ctx, control)["DeliveryStreamStatus"] == "ACTIVE", (
        "the positive control did not reach ACTIVE, so the rejection below proves nothing"
    )

    # Break exactly one thing: the database name.
    missing_db = ctx.unique_name("sim2real_kds_absent_")
    rejected = ctx.unique_name("sim2real-kds-nodb-")
    _register_ds_cleanup(ctx, rejected)
    code, message = _error(lambda: fh.create_delivery_stream(
        DeliveryStreamName=rejected, DeliveryStreamType="DirectPut",
        IcebergDestinationConfiguration=_iceberg_config(
            role_arn, bucket, missing_db, table, catalog)))
    assert code == "InvalidArgumentException", (
        f"the create against the absent database {missing_db!r} raised {code!r}, expected "
        f"InvalidArgumentException"
    )
    want = (f"Role {role_arn} is not authorized to perform: glue:GetTable for the given table or "
            f"the table does not exist.")
    assert message == want, f"the absent-database rejection said {message!r}, expected {want!r}"

    absent_code, absent_message = _error(
        lambda: ctx.client("glue").get_database(Name=missing_db))
    assert absent_code == "EntityNotFoundException", (
        f"GetDatabase on {missing_db!r} raised {absent_code!r} — the rejected CreateDeliveryStream "
        f"created the database implicitly"
    )
    want_absent = f"Database {missing_db} not found."
    assert absent_message == want_absent, (
        f"GetDatabase on the absent database said {absent_message!r}, expected {want_absent!r}"
    )
    live = set(fh.list_delivery_streams(Limit=10000)["DeliveryStreamNames"])
    assert rejected not in live, (
        f"the rejected create left {rejected!r} behind; live streams are {sorted(live)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
