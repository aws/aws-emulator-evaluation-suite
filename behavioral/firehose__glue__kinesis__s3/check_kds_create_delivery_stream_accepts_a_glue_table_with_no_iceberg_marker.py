"""kds-create-delivery-stream-accepts-a-glue-table-with-no-iceberg-marker."""

from __future__ import annotations

import json
import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kds-create-delivery-stream-accepts-a-glue-table-with-no-iceberg-marker"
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
    """The AWS error (code, message) fn() raises; raises if the call succeeds instead."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _mint_bucket(ctx) -> str:
    """A fresh Iceberg sink bucket. The delete is registered before the emptier because
    on_cleanup is LIFO and a non-empty bucket cannot be deleted.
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
    """The role Firehose assumes: read the stream, read/write the sink, and the five Glue actions
    the Iceberg catalog path needs. Returns its ARN.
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
    """A fresh Glue database. `unique_name` yields prefix + 12 hex, so an underscore prefix keeps
    the whole name inside Glue's lowercase-alphanumeric-and-underscore charset."""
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
    """A Glue table under `db`, marked Iceberg by "iceberg-input" (OpenTableFormatInput, which
    creates Iceberg metadata), "table-type-parameter" (Parameters['table_type']='ICEBERG', a label
    only) or "none"."""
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
    """The IcebergDestinationConfiguration with BufferingHints left out, so the service default
    applies unless `overrides` sets it.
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
    """Register the delivery-stream teardown before the create it undoes, including for a create
    expected to fail, so an unexpectedly accepted create does not leak a stream.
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
    """create_delivery_stream with the fresh-role IAM propagation transient retried, bounded."""
    fh = ctx.client("firehose")
    deadline = time.monotonic() + 180.0
    while True:
        try:
            return fh.create_delivery_stream(**kwargs)
        except ClientError as exc:
            message = exc.response["Error"].get("Message", "")
            # A just-created role produces either of these two IAM propagation messages; only
            # these are retried, so a real InvalidArgumentException is raised at once.
            transient = ("unable to assume role" in message
                         or "security token included in the request is invalid" in message)
            if transient and time.monotonic() < deadline:
                time.sleep(5.0)
                continue
            raise


def _wait_ds(ctx, name: str, *, timeout_s=420.0) -> dict:
    """DeliveryStreamDescription once the stream leaves CREATING.

    Polls for ANY terminal state and lets the caller assert on it: waiting only for ACTIVE turns a
    CREATING_FAILED stream into a timeout rather than the status that explains it.
    """
    fh = ctx.client("firehose")
    return _poll(
        lambda: fh.describe_delivery_stream(
            DeliveryStreamName=name)["DeliveryStreamDescription"],
        lambda d: d["DeliveryStreamStatus"] != "CREATING",
        timeout_s=timeout_s, interval_s=5.0,
        description=f"delivery stream {name} left CREATING")


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateDeliveryStream rejects a destination Glue table that does not exist
    (InvalidArgumentException naming glue:GetTable) but accepts, and reaches ACTIVE with, a plain
    table that carries no Iceberg marker.

    Reference: https://docs.aws.amazon.com/firehose/latest/dev/apache-iceberg-destination.html
    """
    bucket = _mint_bucket(ctx)
    role_arn = _mint_role(ctx, bucket)
    db = _mint_database(ctx)
    catalog = _catalog_arn(ctx)
    marked = _mint_table(ctx, db, bucket, "marked_control", "iceberg-input")
    unmarked = _mint_table(ctx, db, bucket, "unmarked_table", "none")

    described = ctx.client("glue").get_table(DatabaseName=db, Name=unmarked)["Table"]
    assert "Parameters" not in described, (
        f"the unmarked table already carries Parameters {described.get('Parameters')!r}; this "
        f"check needs a table with no Iceberg marker of any kind"
    )

    # Positive control: the identical create against the MARKED table.
    control = ctx.unique_name("sim2real-kds-ctl-")
    _register_ds_cleanup(ctx, control)
    _create_ds(ctx, DeliveryStreamName=control, DeliveryStreamType="DirectPut",
               IcebergDestinationConfiguration=_iceberg_config(
                   role_arn, bucket, db, marked, catalog))

    # Break exactly one thing: the destination table has no Iceberg marker.
    accepted = ctx.unique_name("sim2real-kds-unm-")
    _register_ds_cleanup(ctx, accepted)  # BEFORE the create, because it is expected to SUCCEED
    created = _create_ds(ctx, DeliveryStreamName=accepted, DeliveryStreamType="DirectPut",
                         IcebergDestinationConfiguration=_iceberg_config(
                             role_arn, bucket, db, unmarked, catalog))
    assert created["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"the create against the unmarked table returned "
        f"{created['ResponseMetadata']['HTTPStatusCode']!r}"
    )
    desc = _wait_ds(ctx, accepted)
    assert desc["DeliveryStreamStatus"] == "ACTIVE", (
        f"the stream pointed at the unmarked table reached {desc['DeliveryStreamStatus']!r}; real "
        f"Firehose takes it all the way to ACTIVE, so the caller has no create-time signal at all"
    )
    landed = desc["Destinations"][0]["IcebergDestinationDescription"]
    assert landed["DestinationTableConfigurationList"] == [
        {"DestinationTableName": unmarked, "DestinationDatabaseName": db}], (
        f"describe reports {landed['DestinationTableConfigurationList']!r}; the unmarked table was "
        f"accepted and must be reported back verbatim"
    )

    # The other half: EXISTENCE is validated, and the message names the permission it used.
    absent = ctx.unique_name("absent_table_")
    rejected = ctx.unique_name("sim2real-kds-abs-")
    _register_ds_cleanup(ctx, rejected)
    code, message = _error(lambda: ctx.client("firehose").create_delivery_stream(
        DeliveryStreamName=rejected, DeliveryStreamType="DirectPut",
        IcebergDestinationConfiguration=_iceberg_config(
            role_arn, bucket, db, absent, catalog)))
    assert code == "InvalidArgumentException", (
        f"the create against the nonexistent table {absent!r} raised {code!r}, expected "
        f"InvalidArgumentException"
    )
    want = (f"Role {role_arn} is not authorized to perform: glue:GetTable for the given table or "
            f"the table does not exist.")
    assert message == want, (
        f"the nonexistent-table rejection said {message!r}, expected {want!r}"
    )
    live = {name for name in ctx.client("firehose").list_delivery_streams(
        Limit=10000)["DeliveryStreamNames"]}
    assert rejected not in live, (
        f"the rejected create left a delivery stream {rejected!r} behind; live streams are "
        f"{sorted(live)!r}"
    )
    assert accepted in live and control in live, (
        f"the two accepted streams are not both live: {sorted(live)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
