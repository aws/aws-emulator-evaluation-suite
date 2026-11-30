"""kds-iceberg-destination-round-trips-through-describe-delivery-stream."""

from __future__ import annotations

import datetime
import json
import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kds-iceberg-destination-round-trips-through-describe-delivery-stream"
GROUP = "iceberg-destination-config"
SERVICES = ["firehose", "glue", "kinesis", "s3"]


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


def _mint_stream(ctx) -> tuple[str, str]:
    """A fresh provisioned Kinesis source stream; returns (name, arn)."""
    kin = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-kds-")
    ctx.on_cleanup(lambda: kin.delete_stream(StreamName=name, EnforceConsumerDeletion=True))
    kin.create_stream(StreamName=name, ShardCount=1,
                      StreamModeDetails={"StreamMode": "PROVISIONED"})

    def _views() -> tuple[str, str]:
        """(StreamStatus, the code list_shards raises by NAME, or "ok")."""
        status = kin.describe_stream_summary(
            StreamName=name)["StreamDescriptionSummary"]["StreamStatus"]
        try:
            kin.list_shards(StreamName=name)
        except ClientError as exc:
            return status, exc.response["Error"]["Code"]
        return status, "ok"

    # list_shards by name can raise ResourceInUseException briefly after the summary reports
    # ACTIVE, so both views are polled together.
    _poll(_views, lambda got: got == ("ACTIVE", "ok"),
          timeout_s=180.0, interval_s=3.0,
          description=f"kinesis stream {name} is ACTIVE and resolves by name on the data plane")
    return name, kin.describe_stream_summary(
        StreamName=name)["StreamDescriptionSummary"]["StreamARN"]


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


@tags("axis:happy-path", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """A KDS-sourced Iceberg stream's configuration comes back from DescribeDeliveryStream under the
    Description field names, with a service-set DeliveryStartTimestamp, DestinationId and VersionId.
    """
    bucket = _mint_bucket(ctx)
    stream_name, stream_arn = _mint_stream(ctx)
    role_arn = _mint_role(ctx, bucket)
    db = _mint_database(ctx)
    table = _mint_table(ctx, db, bucket, "roundtrip_table", "iceberg-input")
    catalog = _catalog_arn(ctx)

    ds = ctx.unique_name("sim2real-kds-")
    _register_ds_cleanup(ctx, ds)
    created = _create_ds(
        ctx, DeliveryStreamName=ds, DeliveryStreamType="KinesisStreamAsSource",
        KinesisStreamSourceConfiguration={"KinesisStreamARN": stream_arn, "RoleARN": role_arn},
        IcebergDestinationConfiguration=_iceberg_config(
            role_arn, bucket, db, table, catalog,
            BufferingHints={"SizeInMBs": 2, "IntervalInSeconds": 120}))
    assert created["DeliveryStreamARN"].endswith(f":deliverystream/{ds}"), (
        f"CreateDeliveryStream returned {created['DeliveryStreamARN']!r}, which does not name {ds!r}"
    )

    desc = _wait_ds(ctx, ds)
    assert desc["DeliveryStreamStatus"] == "ACTIVE", (
        f"delivery stream {ds} reached {desc['DeliveryStreamStatus']!r}, not ACTIVE"
    )
    assert desc["DeliveryStreamType"] == "KinesisStreamAsSource", (
        f"DeliveryStreamType came back {desc['DeliveryStreamType']!r}"
    )
    source = desc["Source"]["KinesisStreamSourceDescription"]
    assert source["KinesisStreamARN"] == stream_arn, (
        f"the source ARN came back {source['KinesisStreamARN']!r}, expected {stream_arn!r}"
    )
    assert source["RoleARN"] == role_arn, (
        f"the source role came back {source['RoleARN']!r}, expected {role_arn!r}"
    )
    assert isinstance(source.get("DeliveryStartTimestamp"), datetime.datetime), (
        f"Source carries no DeliveryStartTimestamp: {source!r}. The caller never sends one, so "
        f"the service must synthesise it"
    )

    assert len(desc["Destinations"]) == 1, (
        f"expected one destination, describe reports {desc['Destinations']!r}"
    )
    iceberg = desc["Destinations"][0]["IcebergDestinationDescription"]
    assert iceberg["DestinationTableConfigurationList"] == [
        {"DestinationTableName": table, "DestinationDatabaseName": db}], (
        f"the destination table list came back {iceberg['DestinationTableConfigurationList']!r}; a "
        f"list-of-maps must stay a list-of-maps with both keys"
    )
    assert iceberg["CatalogConfiguration"]["CatalogARN"] == catalog, (
        f"the catalog ARN came back {iceberg['CatalogConfiguration']!r}, expected {catalog!r}"
    )
    assert iceberg["BufferingHints"] == {"SizeInMBs": 2, "IntervalInSeconds": 120}, (
        f"the Iceberg buffering hints came back {iceberg['BufferingHints']!r}, expected the "
        f"2 MiB / 120 s the create declared"
    )
    s3_dest = iceberg["S3DestinationDescription"]
    assert s3_dest["BucketARN"] == f"arn:aws:s3:::{bucket}", (
        f"the sink bucket came back {s3_dest['BucketARN']!r}"
    )
    assert s3_dest["ErrorOutputPrefix"] == "errors/", (
        f"the error output prefix came back {s3_dest.get('ErrorOutputPrefix')!r}, expected 'errors/'"
    )
    assert desc["Destinations"][0]["DestinationId"] == "destinationId-000000000001", (
        f"the synthesised DestinationId is {desc['Destinations'][0]['DestinationId']!r}; real "
        f"Firehose numbers the first destination destinationId-000000000001"
    )
    assert desc["VersionId"] == "1", (
        f"a freshly created delivery stream reports VersionId {desc['VersionId']!r}, expected '1'"
    )
    assert stream_name in stream_arn, (
        f"the minted stream ARN {stream_arn!r} does not contain its name {stream_name!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
