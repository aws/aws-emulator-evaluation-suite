"""kds-start-delivery-stream-encryption-rejected-on-a-kinesis-sourced-stream."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kds-start-delivery-stream-encryption-rejected-on-a-kinesis-sourced-stream"
GROUP = "delivery-stream-type"
SERVICES = ["firehose", "glue", "kinesis", "s3"]

#: Tag carried by every resource this check creates.
_TAG_KV = {"Key": "sim2real-check", "Value": CHECK}
_TAG_MAP = {"sim2real-check": CHECK}


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return it, or raise at the deadline."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only not_found codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; raises if the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it")


def _mint_bucket(ctx) -> str:
    """A fresh sink bucket, emptied before deletion at cleanup.

    on_cleanup is LIFO, so the delete is registered before the emptier.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-kds-")

    def _empty() -> None:
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
                batch = [{"Key": o["Key"]} for o in page.get("Contents", [])]
                if batch:
                    s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    ctx.on_cleanup(_empty)
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one region that refuses an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG_KV]})
    return bucket


def _mint_stream(ctx, name: str | None = None) -> tuple[str, str]:
    """A provisioned one-shard Kinesis stream; returns (name, arn) once it is ACTIVE."""
    kin = ctx.client("kinesis")
    name = name or ctx.unique_name("sim2real-kds-")
    ctx.on_cleanup(_teardown(
        lambda: kin.delete_stream(StreamName=name, EnforceConsumerDeletion=True),
        "ResourceNotFoundException"))
    kin.create_stream(StreamName=name, ShardCount=1,
                      StreamModeDetails={"StreamMode": "PROVISIONED"}, Tags=_TAG_MAP)

    def _views() -> tuple[str, str]:
        """(StreamStatus, the code list_shards raises by name, or "ok")."""
        status = kin.describe_stream_summary(
            StreamName=name)["StreamDescriptionSummary"]["StreamStatus"]
        try:
            kin.list_shards(StreamName=name)
        except ClientError as exc:
            return status, exc.response["Error"]["Code"]
        return status, "ok"

    # ListShards can raise ResourceInUseException briefly after the summary reports ACTIVE.
    _poll(_views, lambda got: got == ("ACTIVE", "ok"),
          timeout_s=180.0, interval_s=3.0,
          description=f"kinesis stream {name} is ACTIVE and resolves by name on the data plane")
    return name, kin.describe_stream_summary(
        StreamName=name)["StreamDescriptionSummary"]["StreamARN"]


def _mint_role(ctx, bucket: str) -> str:
    """The role Firehose assumes: read the stream, read/write the sink, Glue catalog access."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-kds-")
    # LIFO: the role delete is registered first so it pops last, after its inline policy.
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="firehose-iceberg"),
        "NoSuchEntity"))
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow",
                       "Principal": {"Service": "firehose.amazonaws.com"},
                       "Action": "sts:AssumeRole"}]}), Tags=[_TAG_KV])
    iam.put_role_policy(RoleName=role, PolicyName="firehose-iceberg", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject",
                        "s3:GetBucketLocation", "s3:ListBucket",
                        "s3:ListBucketMultipartUploads", "s3:AbortMultipartUpload"],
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
    """A fresh Glue database; the underscore prefix keeps the name in Glue's allowed charset."""
    glue = ctx.client("glue")
    db = ctx.unique_name("sim2real_kds_")
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))
    glue.create_database(DatabaseInput={"Name": db}, Tags=_TAG_MAP)
    return db


_COLUMNS = [{"Name": "id", "Type": "string"},
            {"Name": "data", "Type": "string"},
            {"Name": "timestamp", "Type": "timestamp"}]


def _mint_table(ctx, db: str, bucket: str, table: str) -> str:
    """A Glue table under db created through OpenTableFormatInput.IcebergInput."""
    glue = ctx.client("glue")
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=db, Name=table),
                             "EntityNotFoundException"))
    glue.create_table(
        DatabaseName=db,
        TableInput={"Name": table, "TableType": "EXTERNAL_TABLE",
                    "StorageDescriptor": {"Columns": list(_COLUMNS),
                                          "Location": f"s3://{bucket}/iceberg/{table}/"}},
        OpenTableFormatInput={"IcebergInput": {"MetadataOperation": "CREATE", "Version": "2"}})
    return table


def _iceberg_config(role_arn: str, bucket: str, db: str, table: str, catalog_arn: str) -> dict:
    """An IcebergDestinationConfiguration with nothing defaulted."""
    return {
        "RoleARN": role_arn,
        "CatalogConfiguration": {"CatalogARN": catalog_arn},
        "DestinationTableConfigurationList": [
            {"DestinationDatabaseName": db, "DestinationTableName": table}],
        "S3Configuration": {"RoleARN": role_arn, "BucketARN": f"arn:aws:s3:::{bucket}",
                            "ErrorOutputPrefix": "errors/"},
    }


def _catalog_arn(ctx) -> str:
    return f"arn:aws:glue:{ctx.region}:{ctx.account}:catalog"


def _register_ds_cleanup(ctx, name: str) -> None:
    """Register the delivery-stream teardown before the create, so an unexpectedly accepted
    create is still removed; raises if the stream is still there after the bound."""
    fh = ctx.client("firehose")

    def _net() -> None:
        try:
            fh.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        deadline = time.monotonic() + 300.0
        while time.monotonic() < deadline:
            try:
                fh.describe_delivery_stream(DeliveryStreamName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            time.sleep(5.0)
        raise RuntimeError(f"delivery stream {name} still exists 300s after delete")

    ctx.on_cleanup(_net)


def _create_ds(ctx, **kwargs) -> dict:
    """create_delivery_stream, retrying the fresh-role IAM propagation transient within a bound."""
    fh = ctx.client("firehose")
    deadline = time.monotonic() + 180.0
    while True:
        try:
            return fh.create_delivery_stream(**kwargs)
        except ClientError as exc:
            message = exc.response["Error"].get("Message", "")
            # A role created seconds earlier yields either message while IAM propagates; only
            # these two are retried so a real InvalidArgumentException still raises at once.
            transient = ("unable to assume role" in message
                         or "security token included in the request is invalid" in message)
            if transient and time.monotonic() < deadline:
                time.sleep(5.0)
                continue
            raise


def _wait_ds(ctx, name: str, *, timeout_s=420.0) -> dict:
    """DeliveryStreamDescription once the stream leaves CREATING, whatever state it settles in."""
    fh = ctx.client("firehose")
    return _poll(
        lambda: fh.describe_delivery_stream(
            DeliveryStreamName=name)["DeliveryStreamDescription"],
        lambda d: d["DeliveryStreamStatus"] != "CREATING",
        timeout_s=timeout_s, interval_s=5.0,
        description=f"delivery stream {name} left CREATING")


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartDeliveryStreamEncryption is refused on a KinesisStreamAsSource stream, since SSE exists
    only for DirectPut, while the same call on a DirectPut twin settles ENABLED.
    """
    bucket = _mint_bucket(ctx)
    _stream_name, stream_arn = _mint_stream(ctx)
    role_arn = _mint_role(ctx, bucket)
    db = _mint_database(ctx)
    table = _mint_table(ctx, db, bucket, "sse_table")
    catalog = _catalog_arn(ctx)
    fh = ctx.client("firehose")
    sse = {"KeyType": "AWS_OWNED_CMK"}

    direct = ctx.unique_name("sim2real-kds-dp-")
    _register_ds_cleanup(ctx, direct)
    _create_ds(ctx, DeliveryStreamName=direct, DeliveryStreamType="DirectPut",
               IcebergDestinationConfiguration=_iceberg_config(
                   role_arn, bucket, db, table, catalog),
               Tags=[_TAG_KV])
    sourced = ctx.unique_name("sim2real-kds-src-")
    _register_ds_cleanup(ctx, sourced)
    _create_ds(ctx, DeliveryStreamName=sourced, DeliveryStreamType="KinesisStreamAsSource",
               KinesisStreamSourceConfiguration={"KinesisStreamARN": stream_arn,
                                                "RoleARN": role_arn},
               IcebergDestinationConfiguration=_iceberg_config(
                   role_arn, bucket, db, table, catalog),
               Tags=[_TAG_KV])
    for name in (direct, sourced):
        status = _wait_ds(ctx, name)["DeliveryStreamStatus"]
        assert status == "ACTIVE", f"delivery stream {name} reached {status!r}, not ACTIVE"

    # Positive control: the identical call on the DirectPut twin.
    fh.start_delivery_stream_encryption(DeliveryStreamName=direct,
                                        DeliveryStreamEncryptionConfigurationInput=sse)
    enabled = _poll(
        lambda: fh.describe_delivery_stream(DeliveryStreamName=direct)[
            "DeliveryStreamDescription"]["DeliveryStreamEncryptionConfiguration"],
        lambda c: c["Status"] == "ENABLED",
        timeout_s=180.0, interval_s=5.0, description="the DirectPut stream's SSE settled")
    assert (enabled["Status"], enabled.get("KeyType")) == ("ENABLED", "AWS_OWNED_CMK"), (
        f"the DirectPut control settled {enabled!r}, expected ENABLED with AWS_OWNED_CMK"
    )

    # Break exactly one thing: the stream's source type.
    got = _error(lambda: fh.start_delivery_stream_encryption(
        DeliveryStreamName=sourced, DeliveryStreamEncryptionConfigurationInput=sse))
    want = ("InvalidArgumentException",
            f"Cannot enable encryption for a delivery stream {sourced} with delivery stream "
            f"type KinesisStreamAsSource")
    assert got == want, (
        f"StartDeliveryStreamEncryption on the KinesisStreamAsSource stream raised {got!r}, "
        f"expected {want!r}"
    )
    after = fh.describe_delivery_stream(DeliveryStreamName=sourced)["DeliveryStreamDescription"]
    assert "DeliveryStreamEncryptionConfiguration" not in after, (
        f"the refused call left the KinesisStreamAsSource stream reporting "
        f"{after.get('DeliveryStreamEncryptionConfiguration')!r}"
    )
    assert after["DeliveryStreamStatus"] == "ACTIVE", (
        f"the refused call moved the stream to {after['DeliveryStreamStatus']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
