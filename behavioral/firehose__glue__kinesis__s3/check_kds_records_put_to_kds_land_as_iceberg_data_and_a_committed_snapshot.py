"""kds-records-put-to-kds-land-as-iceberg-data-and-a-committed-snapshot."""

from __future__ import annotations

import json
import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kds-records-put-to-kds-land-as-iceberg-data-and-a-committed-snapshot"
GROUP = "iceberg-delivery-e2e"
SERVICES = ["firehose", "glue", "kinesis", "s3"]

#: Delivery latency has a long tail: the first data object can take minutes even with 60 s / 1 MiB
#: buffering hints, and the snapshot commit lags it.
_DELIVERY_DEADLINE_S = 900

#: Small enough for one put_records call (the limit is 500 records / 5 MiB) and large enough that
#: the snapshot's added-records count is a real number rather than 1.
_PUT_RECORDS = 8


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


def _keys(ctx, bucket: str, prefix: str = "") -> list[str]:
    """Every key under prefix, paginated: an Iceberg delivery writes many small objects."""
    s3 = ctx.client("s3")
    out: list[str] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        out += [o["Key"] for o in page.get("Contents", [])]
    return out


def _mint_bucket(ctx) -> str:
    """A fresh Iceberg sink bucket, emptied and deleted on cleanup.

    The delete is registered before the emptier: on_cleanup is LIFO and a non-empty bucket cannot
    be deleted.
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

    # Eventual consistency: list_shards can raise ResourceInUseException briefly after
    # DescribeStreamSummary reports ACTIVE, so both views are polled together.
    _poll(_views, lambda got: got == ("ACTIVE", "ok"),
          timeout_s=180.0, interval_s=3.0,
          description=f"kinesis stream {name} is ACTIVE and resolves by name on the data plane")
    return name, kin.describe_stream_summary(
        StreamName=name)["StreamDescriptionSummary"]["StreamARN"]


def _mint_role(ctx, bucket: str) -> str:
    """The role Firehose assumes: read the stream, read/write the sink, and the Glue catalog path.

    Returns its ARN.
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


#: The table schema the delivered records match.
_COLUMNS = [{"Name": "id", "Type": "string"},
            {"Name": "data", "Type": "string"},
            {"Name": "timestamp", "Type": "timestamp"}]


def _mint_table(ctx, db: str, bucket: str, table: str, marker: str) -> str:
    """A Glue table under `db`, marked Iceberg by one of the two routes, or by neither.

    "iceberg-input" uses OpenTableFormatInput (mints real Iceberg metadata); "table-type-parameter"
    only sets Parameters['table_type']='ICEBERG', which labels the row; "none" sets neither.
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
    """An IcebergDestinationConfiguration; BufferingHints comes only from `overrides`."""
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
    """Register the delivery-stream teardown BEFORE the create it undoes.

    A create expected to fail that is accepted would otherwise leave a stream with no cleanup.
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
            # A role created seconds earlier yields either message while IAM propagates; only
            # these are retried so a real InvalidArgumentException is raised at once.
            transient = ("unable to assume role" in message
                         or "security token included in the request is invalid" in message)
            if transient and time.monotonic() < deadline:
                time.sleep(5.0)
                continue
            raise


def _wait_ds(ctx, name: str, *, timeout_s=420.0) -> dict:
    """DeliveryStreamDescription once the stream leaves CREATING.

    Waits for any terminal state so a CREATING_FAILED stream surfaces as a status, not a timeout.
    """
    fh = ctx.client("firehose")
    return _poll(
        lambda: fh.describe_delivery_stream(
            DeliveryStreamName=name)["DeliveryStreamDescription"],
        lambda d: d["DeliveryStreamStatus"] != "CREATING",
        timeout_s=timeout_s, interval_s=5.0,
        description=f"delivery stream {name} left CREATING")


# timing:real-time — buffer: 60 s https://docs.aws.amazon.com/firehose/latest/APIReference/API_BufferingHints.html
@tags("axis:happy-path", "concern:e2e", "concern:eventing", "concern:data-plane", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """Kinesis records delivered by Firehose land as Parquet and commit one Iceberg snapshot.

    Checks the snap/manifest/metadata objects, the advanced catalog metadata_location and the
    snapshot's added-records count.

    Reference: https://docs.aws.amazon.com/firehose/latest/dev/apache-iceberg-destination.html
    """
    bucket = _mint_bucket(ctx)
    stream_name, stream_arn = _mint_stream(ctx)
    role_arn = _mint_role(ctx, bucket)
    db = _mint_database(ctx)
    table = _mint_table(ctx, db, bucket, "delivery_table", "iceberg-input")
    glue = ctx.client("glue")
    first_metadata = glue.get_table(
        DatabaseName=db, Name=table)["Table"]["Parameters"]["metadata_location"]

    ds = ctx.unique_name("sim2real-kds-e2e-")
    _register_ds_cleanup(ctx, ds)
    _create_ds(ctx, DeliveryStreamName=ds, DeliveryStreamType="KinesisStreamAsSource",
               KinesisStreamSourceConfiguration={"KinesisStreamARN": stream_arn,
                                                "RoleARN": role_arn},
               IcebergDestinationConfiguration=_iceberg_config(
                   role_arn, bucket, db, table, _catalog_arn(ctx),
                   BufferingHints={"SizeInMBs": 1, "IntervalInSeconds": 60}))
    assert _wait_ds(ctx, ds)["DeliveryStreamStatus"] == "ACTIVE", (
        f"delivery stream {ds} did not reach ACTIVE, so nothing downstream can be graded"
    )

    put = ctx.client("kinesis").put_records(StreamName=stream_name, Records=[
        {"Data": json.dumps({"id": f"e2e-{i}", "data": "payload",
                            "timestamp": "2026-01-01T00:00:00Z"}).encode() + b"\n",
         "PartitionKey": f"k{i}"} for i in range(_PUT_RECORDS)])
    assert put["FailedRecordCount"] == 0, (
        f"the producer batch failed {put['FailedRecordCount']} of {_PUT_RECORDS} records: "
        f"{put['Records']!r}"
    )

    # Poll for ANY new object under the table's metadata prefix rather than for a key we predicted:
    # exiting on "the key I expected appeared" makes the membership assertion unable to fail.
    committed = _poll(
        lambda: _keys(ctx, bucket, f"iceberg/{table}/"),
        lambda got: (any(k.startswith(f"iceberg/{table}/data/") for k in got)
                     and any(k.endswith(".avro") for k in got)),
        timeout_s=_DELIVERY_DEADLINE_S, interval_s=15.0,
        description=f"Firehose delivered into iceberg/{table}/ and committed a snapshot")

    data_objects = [k for k in committed if k.startswith(f"iceberg/{table}/data/")]
    assert data_objects, f"no data object landed; the table prefix holds {committed!r}"
    assert all(k.endswith(".parquet") for k in data_objects), (
        f"Firehose wrote non-Parquet data objects {data_objects!r}; an Iceberg destination writes "
        f"Parquet"
    )
    metadata_objects = [k for k in committed if k.startswith(f"iceberg/{table}/metadata/")]
    snapshots = [k for k in metadata_objects if "/snap-" in k and k.endswith(".avro")]
    manifests = [k for k in metadata_objects if k.endswith("-m0.avro")]
    versions = sorted(k for k in metadata_objects if k.endswith(".metadata.json"))
    assert len(snapshots) == 1, (
        f"expected exactly one manifest-list snap-*.avro, the metadata prefix holds "
        f"{metadata_objects!r}"
    )
    assert len(manifests) == 1, (
        f"expected exactly one manifest *-m0.avro, the metadata prefix holds {metadata_objects!r}"
    )
    assert len(versions) == 2, (
        f"expected two metadata.json versions after one commit (the create's 00000 and the "
        f"commit's 00001), got {versions!r}"
    )

    advanced = glue.get_table(DatabaseName=db, Name=table)["Table"]["Parameters"]
    assert advanced["metadata_location"] != first_metadata, (
        f"the catalog still points at the pre-delivery metadata {first_metadata!r}; a commit must "
        f"advance metadata_location, otherwise the delivered data is invisible to every reader"
    )
    assert advanced["metadata_location"] == f"s3://{bucket}/{versions[-1]}", (
        f"the catalog points at {advanced['metadata_location']!r} but the newest metadata object is "
        f"{versions[-1]!r}"
    )
    latest = json.loads(ctx.client("s3").get_object(
        Bucket=bucket, Key=versions[-1])["Body"].read())
    assert len(latest["snapshots"]) == 1, (
        f"the committed metadata.json carries {latest['snapshots']!r}; exactly one snapshot must "
        f"exist after one delivery window"
    )
    assert latest["current-snapshot-id"] == latest["snapshots"][0]["snapshot-id"], (
        f"current-snapshot-id {latest['current-snapshot-id']!r} does not name the only snapshot "
        f"{latest['snapshots'][0]['snapshot-id']!r}"
    )
    added = int(latest["snapshots"][0]["summary"]["added-records"])
    assert added == _PUT_RECORDS, (
        f"the snapshot summary reports added-records {added}, expected the {_PUT_RECORDS} records "
        f"the producer put"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
