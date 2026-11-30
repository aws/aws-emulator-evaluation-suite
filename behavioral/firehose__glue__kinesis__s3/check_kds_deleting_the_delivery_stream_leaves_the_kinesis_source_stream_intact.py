"""kds-deleting-the-delivery-stream-leaves-the-kinesis-source-stream-intact."""

from __future__ import annotations

import json
import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kds-deleting-the-delivery-stream-leaves-the-kinesis-source-stream-intact"
GROUP = "iceberg-delivery-e2e"
SERVICES = ["firehose", "glue", "kinesis", "s3"]

_SUCCEEDED = ("<succeeded>", "")


def _absent_error(fn) -> tuple[str, str]:
    """The error (code, message) fn() raises, or _SUCCEEDED when it succeeds (the resource still
    exists)."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    return _SUCCEEDED


#: Firehose deletes asynchronously; the stream sits in DELETING first.
_TEARDOWN_DEADLINE_S = 240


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


@tags("axis:happy-path", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """DeleteDeliveryStream removes a KDS-sourced Iceberg stream but leaves the source Kinesis
    stream ACTIVE, writable and holding its records, and the Glue table's metadata_location intact.
    """
    bucket = _mint_bucket(ctx)
    stream_name, stream_arn = _mint_stream(ctx)
    role_arn = _mint_role(ctx, bucket)
    db = _mint_database(ctx)
    table = _mint_table(ctx, db, bucket, "teardown_table", "iceberg-input")
    kin = ctx.client("kinesis")
    fh = ctx.client("firehose")
    metadata_before = ctx.client("glue").get_table(
        DatabaseName=db, Name=table)["Table"]["Parameters"]["metadata_location"]

    ds = ctx.unique_name("sim2real-kds-td-")
    _register_ds_cleanup(ctx, ds)
    _create_ds(ctx, DeliveryStreamName=ds, DeliveryStreamType="KinesisStreamAsSource",
               KinesisStreamSourceConfiguration={"KinesisStreamARN": stream_arn,
                                                "RoleARN": role_arn},
               IcebergDestinationConfiguration=_iceberg_config(
                   role_arn, bucket, db, table, _catalog_arn(ctx)))
    assert _wait_ds(ctx, ds)["DeliveryStreamStatus"] == "ACTIVE", (
        f"delivery stream {ds} did not reach ACTIVE"
    )
    seeded = kin.put_records(StreamName=stream_name, Records=[
        {"Data": b'{"id":"pre-delete"}\n', "PartitionKey": "pk"}])
    assert seeded["FailedRecordCount"] == 0, (
        f"seeding the source stream failed: {seeded['Records']!r}"
    )

    fh.delete_delivery_stream(DeliveryStreamName=ds)
    code, message = _poll(lambda: _absent_error(
                     lambda: fh.describe_delivery_stream(DeliveryStreamName=ds)),
                 lambda got: got != _SUCCEEDED,
                 timeout_s=_TEARDOWN_DEADLINE_S, interval_s=5.0,
                 description=f"delivery stream {ds} stopped describing")
    assert code == "ResourceNotFoundException", (
        f"describe_delivery_stream on the deleted stream {ds!r} raised {code!r}, expected "
        f"ResourceNotFoundException"
    )
    account = role_arn.split(":")[4]
    assert message == f"Firehose under account {account} not found.", (
        f"describe_delivery_stream on the deleted stream {ds!r} must report it not found, got "
        f"{message!r}"
    )
    assert ds not in fh.list_delivery_streams(Limit=10000)["DeliveryStreamNames"], (
        f"the deleted stream {ds!r} is still listed"
    )

    summary = kin.describe_stream_summary(StreamName=stream_name)["StreamDescriptionSummary"]
    assert summary["StreamStatus"] == "ACTIVE", (
        f"the source stream {stream_name!r} is {summary['StreamStatus']!r} after the consumer was "
        f"deleted; deleting a delivery stream must not touch the stream it read"
    )
    assert summary["OpenShardCount"] == 1, (
        f"the source stream reports {summary['OpenShardCount']!r} open shards after the delete"
    )
    still_writable = kin.put_records(StreamName=stream_name, Records=[
        {"Data": b'{"id":"post-delete"}\n', "PartitionKey": "pk"}])
    assert still_writable["FailedRecordCount"] == 0, (
        f"the source stream stopped accepting writes after the consumer was deleted: "
        f"{still_writable['Records']!r}"
    )
    iterator = kin.get_shard_iterator(
        StreamName=stream_name, ShardId=kin.list_shards(
            StreamName=stream_name)["Shards"][0]["ShardId"],
        ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
    kept = _poll(lambda: kin.get_records(ShardIterator=iterator, Limit=50)["Records"],
                 lambda records: len(records) >= 2,
                 timeout_s=120.0, interval_s=3.0,
                 description="both records survived the consumer's deletion")
    assert [json.loads(r["Data"])["id"] for r in kept[:2]] == ["pre-delete", "post-delete"], (
        f"the source stream holds {[json.loads(r['Data'])['id'] for r in kept]!r}; the record "
        f"written before the delete must survive it"
    )
    assert ctx.client("glue").get_table(
        DatabaseName=db, Name=table)["Table"]["Parameters"]["metadata_location"] == (
        metadata_before), (
        f"the destination Glue table's metadata_location changed when the delivery stream was "
        f"deleted; it was {metadata_before!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
