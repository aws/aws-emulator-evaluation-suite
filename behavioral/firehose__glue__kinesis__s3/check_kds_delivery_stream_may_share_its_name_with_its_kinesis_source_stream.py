"""kds-delivery-stream-may-share-its-name-with-its-kinesis-source-stream."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kds-delivery-stream-may-share-its-name-with-its-kinesis-source-stream"
GROUP = "delivery-stream-naming"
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


@tags("axis:happy-path", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A delivery stream may take the exact name of the Kinesis stream it reads, because the two
    services keep separate namespaces, while a second Firehose create under that name is refused.
    """
    bucket = _mint_bucket(ctx)
    shared = ctx.unique_name("sim2real-kds-same-")
    stream_name, stream_arn = _mint_stream(ctx, shared)
    role_arn = _mint_role(ctx, bucket)
    db = _mint_database(ctx)
    table = _mint_table(ctx, db, bucket, "shared_name_table")
    catalog = _catalog_arn(ctx)
    fh = ctx.client("firehose")
    kin = ctx.client("kinesis")

    _register_ds_cleanup(ctx, shared)
    created = _create_ds(
        ctx, DeliveryStreamName=shared, DeliveryStreamType="KinesisStreamAsSource",
        KinesisStreamSourceConfiguration={"KinesisStreamARN": stream_arn, "RoleARN": role_arn},
        IcebergDestinationConfiguration=_iceberg_config(role_arn, bucket, db, table, catalog),
        Tags=[_TAG_KV])
    want_ds_arn = f"arn:aws:firehose:{ctx.region}:{ctx.account}:deliverystream/{shared}"
    assert created["DeliveryStreamARN"] == want_ds_arn, (
        f"CreateDeliveryStream returned {created['DeliveryStreamARN']!r}, expected {want_ds_arn!r}"
    )
    desc = _wait_ds(ctx, shared)
    assert desc["DeliveryStreamStatus"] == "ACTIVE", (
        f"the delivery stream sharing its source's name reached {desc['DeliveryStreamStatus']!r}"
    )
    assert desc["DeliveryStreamARN"] == want_ds_arn, (
        f"DescribeDeliveryStream reports {desc['DeliveryStreamARN']!r}, expected {want_ds_arn!r}"
    )
    source = desc["Source"]["KinesisStreamSourceDescription"]["KinesisStreamARN"]
    want_stream_arn = f"arn:aws:kinesis:{ctx.region}:{ctx.account}:stream/{shared}"
    assert source == stream_arn == want_stream_arn, (
        f"the delivery stream's source is {source!r}; the Kinesis stream is {stream_arn!r}, "
        f"expected both to be {want_stream_arn!r}"
    )

    # The Kinesis stream of the same name is untouched by the Firehose create.
    summary = kin.describe_stream_summary(StreamName=stream_name)["StreamDescriptionSummary"]
    assert (summary["StreamStatus"], summary["StreamARN"]) == ("ACTIVE", want_stream_arn), (
        f"the Kinesis stream reports {(summary['StreamStatus'], summary['StreamARN'])!r} after a "
        f"delivery stream took its name, expected ('ACTIVE', {want_stream_arn!r})"
    )
    listed = fh.list_delivery_streams(Limit=10000)["DeliveryStreamNames"]
    assert listed.count(shared) == 1, (
        f"ListDeliveryStreams lists {shared!r} {listed.count(shared)} times, expected once"
    )

    # Within Firehose the name is held: a DirectPut create under it is refused.
    got = _error(lambda: fh.create_delivery_stream(
        DeliveryStreamName=shared, DeliveryStreamType="DirectPut",
        IcebergDestinationConfiguration=_iceberg_config(role_arn, bucket, db, table, catalog)))
    want = ("ResourceInUseException",
            f"Firehose {shared} under accountId {ctx.account} already exists")
    assert got == want, (
        f"a second Firehose create under {shared!r} raised {got!r}, expected {want!r}"
    )
    after = fh.describe_delivery_stream(DeliveryStreamName=shared)["DeliveryStreamDescription"]
    assert (after["DeliveryStreamType"], after["VersionId"]) == (
            "KinesisStreamAsSource", desc["VersionId"]), (
        f"the refused create changed the live stream to "
        f"{(after['DeliveryStreamType'], after['VersionId'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
