"""kds-list-delivery-streams-filters-by-delivery-stream-type."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kds-list-delivery-streams-filters-by-delivery-stream-type"
GROUP = "delivery-stream-listing"
SERVICES = ["firehose", "glue", "kinesis", "s3"]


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
    return bucket


def _mint_stream(ctx, name: str | None = None) -> tuple[str, str]:
    """A provisioned one-shard Kinesis stream; returns (name, arn) once it is ACTIVE."""
    kin = ctx.client("kinesis")
    name = name or ctx.unique_name("sim2real-kds-")
    ctx.on_cleanup(_teardown(
        lambda: kin.delete_stream(StreamName=name, EnforceConsumerDeletion=True),
        "ResourceNotFoundException"))
    kin.create_stream(StreamName=name, ShardCount=1,
                      StreamModeDetails={"StreamMode": "PROVISIONED"})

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
                       "Action": "sts:AssumeRole"}]}))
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
    glue.create_database(DatabaseInput={"Name": db})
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


def _names(fh, **kwargs) -> list[str]:
    """Every name ListDeliveryStreams returns for kwargs, walked page by page."""
    out: list[str] = []
    for _ in range(200):
        page = fh.list_delivery_streams(Limit=10000, **kwargs)
        out += page["DeliveryStreamNames"]
        if not page["HasMoreDeliveryStreams"]:
            return out
        assert page["DeliveryStreamNames"], (
            f"HasMoreDeliveryStreams with an empty page: {page!r}"
        )
        kwargs["ExclusiveStartDeliveryStreamName"] = page["DeliveryStreamNames"][-1]
    raise AssertionError(f"the ListDeliveryStreams walk did not terminate: {out!r}")


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListDeliveryStreams with DeliveryStreamType returns only streams of that type, in name order,
    and a filtered page resumed after one name skips a stream of the other type sorting next.
    """
    bucket = _mint_bucket(ctx)
    _stream_name, stream_arn = _mint_stream(ctx)
    role_arn = _mint_role(ctx, bucket)
    db = _mint_database(ctx)
    table = _mint_table(ctx, db, bucket, "filter_table")
    catalog = _catalog_arn(ctx)
    fh = ctx.client("firehose")

    base = ctx.unique_name("sim2real-kds-flt-")
    sourced_a, direct_b, sourced_c = f"{base}-a", f"{base}-b", f"{base}-c"
    for name in (sourced_a, direct_b, sourced_c):
        _register_ds_cleanup(ctx, name)
        kwargs = {"DeliveryStreamName": name,
                  "IcebergDestinationConfiguration": _iceberg_config(
                      role_arn, bucket, db, table, catalog)}
        if name == direct_b:
            kwargs["DeliveryStreamType"] = "DirectPut"
        else:
            kwargs["DeliveryStreamType"] = "KinesisStreamAsSource"
            kwargs["KinesisStreamSourceConfiguration"] = {"KinesisStreamARN": stream_arn,
                                                          "RoleARN": role_arn}
        _create_ds(ctx, **kwargs)
    for name in (sourced_a, direct_b, sourced_c):
        status = _wait_ds(ctx, name)["DeliveryStreamStatus"]
        assert status == "ACTIVE", f"delivery stream {name} reached {status!r}, not ACTIVE"

    mine = {sourced_a, direct_b, sourced_c}
    everything = [n for n in _names(fh) if n in mine]
    assert everything == [sourced_a, direct_b, sourced_c], (
        f"the unfiltered listing holds {everything!r} of this check's streams, expected all three "
        f"in name order"
    )
    sourced = [n for n in _names(fh, DeliveryStreamType="KinesisStreamAsSource") if n in mine]
    assert sourced == [sourced_a, sourced_c], (
        f"DeliveryStreamType=KinesisStreamAsSource lists {sourced!r}, expected "
        f"{[sourced_a, sourced_c]!r} without the DirectPut stream"
    )
    direct = [n for n in _names(fh, DeliveryStreamType="DirectPut") if n in mine]
    assert direct == [direct_b], (
        f"DeliveryStreamType=DirectPut lists {direct!r}, expected {[direct_b]!r}"
    )

    # Resuming a filtered walk after sourced_a must skip direct_b, which sorts next overall.
    walked: list[str] = []
    cursor = sourced_a
    for _ in range(50):
        page = fh.list_delivery_streams(Limit=1, DeliveryStreamType="KinesisStreamAsSource",
                                        ExclusiveStartDeliveryStreamName=cursor)
        walked += page["DeliveryStreamNames"]
        if sourced_c in walked or not page["HasMoreDeliveryStreams"]:
            break
        if page["DeliveryStreamNames"]:
            cursor = page["DeliveryStreamNames"][-1]
    assert sourced_a not in walked and direct_b not in walked and sourced_c in walked, (
        f"the filtered walk after {sourced_a!r} returned {walked!r}; it must exclude the start "
        f"name and the DirectPut stream and reach {sourced_c!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
