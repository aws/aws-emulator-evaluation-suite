"""kds-sourced-delivery-stream-starts-at-latest-and-skips-earlier-records."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kds-sourced-delivery-stream-starts-at-latest-and-skips-earlier-records"
GROUP = "kds-source-stream"
SERVICES = ["firehose", "kinesis", "s3"]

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


def _keys(ctx, bucket: str, prefix: str = "") -> list[str]:
    """Every key under prefix, paginated."""
    s3 = ctx.client("s3")
    out: list[str] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        out += [o["Key"] for o in page.get("Contents", [])]
    return out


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


_DELIVERY_DEADLINE_S = 900.0
_WRITE_EVERY_S = 20.0


def _delivered(ctx, bucket: str, seen: dict) -> list[str]:
    """Every record id delivered under data/, reading each object once."""
    s3 = ctx.client("s3")
    for key in _keys(ctx, bucket, "data/"):
        if key not in seen:
            body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
            seen[key] = [json.loads(line)["id"] for line in body.splitlines() if line.strip()]
    return [rid for ids in seen.values() for rid in ids]


# timing:real-time — buffer: 60 s https://docs.aws.amazon.com/firehose/latest/APIReference/API_BufferingHints.html
@tags("axis:negative-delivery", "concern:data-plane", "concern:e2e", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A Kinesis-sourced delivery stream starts reading at LATEST: records already in the source
    before the delivery stream existed are never delivered, while records written after are.
    Reference: https://docs.aws.amazon.com/firehose/latest/dev/writing-with-kinesis-streams.html
    """
    bucket = _mint_bucket(ctx)
    stream_name, stream_arn = _mint_stream(ctx)
    role_arn = _mint_role(ctx, bucket)
    kin = ctx.client("kinesis")

    early = [f"early-{i}" for i in range(3)]
    put = kin.put_records(StreamName=stream_name, Records=[
        {"Data": json.dumps({"id": rid}).encode() + b"\n", "PartitionKey": "pk"} for rid in early])
    assert put["FailedRecordCount"] == 0, f"the early write failed: {put['Records']!r}"

    ds = ctx.unique_name("sim2real-kds-latest-")
    _register_ds_cleanup(ctx, ds)
    _create_ds(ctx, DeliveryStreamName=ds, DeliveryStreamType="KinesisStreamAsSource",
               KinesisStreamSourceConfiguration={"KinesisStreamARN": stream_arn,
                                                "RoleARN": role_arn},
               ExtendedS3DestinationConfiguration={
                   "RoleARN": role_arn, "BucketARN": f"arn:aws:s3:::{bucket}",
                   "Prefix": "data/", "ErrorOutputPrefix": "errors/",
                   "BufferingHints": {"IntervalInSeconds": 60, "SizeInMBs": 1}},
               Tags=[_TAG_KV])
    desc = _wait_ds(ctx, ds)
    assert desc["DeliveryStreamStatus"] == "ACTIVE", (
        f"the delivery stream reached {desc['DeliveryStreamStatus']!r}, not ACTIVE"
    )

    # One partition key keeps every record on one shard in write order, so a delivered late
    # record bounds the early ones: a reader from TRIM_HORIZON would have passed them first.
    late: list[str] = []
    seen: dict = {}
    # A late record is written every _WRITE_EVERY_S until the reader picks one up; delivery is polled every 2 s.
    deadline = time.monotonic() + _DELIVERY_DEADLINE_S
    next_write = time.monotonic()
    while True:
        if set(late) & set(_delivered(ctx, bucket, seen)):
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"none of the late records {late!r} was delivered within {_DELIVERY_DEADLINE_S}s"
            )
        if time.monotonic() >= next_write:
            rid = f"late-{len(late)}"
            put = kin.put_record(StreamName=stream_name, PartitionKey="pk",
                                 Data=json.dumps({"id": rid}).encode() + b"\n")
            assert put["SequenceNumber"], f"the late write returned no sequence number: {put!r}"
            late.append(rid)
            next_write = time.monotonic() + _WRITE_EVERY_S
        time.sleep(2.0)

    delivered = _delivered(ctx, bucket, seen)
    leaked = sorted(set(early) & set(delivered))
    assert not leaked, (
        f"records written before the delivery stream existed were delivered: {leaked!r}; "
        f"a Kinesis-sourced stream starts at LATEST"
    )
    assert set(delivered) <= set(late), (
        f"the destination holds {sorted(set(delivered) - set(late))!r}, which nobody wrote after "
        f"the delivery stream was created"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
