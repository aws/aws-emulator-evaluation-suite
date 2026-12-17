"""metric-stream-opentelemetry07-lands-one-minute-double-summary-with-string-labels."""
from __future__ import annotations

import datetime as dt
import json
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metric-stream-opentelemetry07-lands-one-minute-double-summary-with-string-labels"
GROUP = "metric-stream-format"
SERVICES = ["cloudwatch", "firehose", "s3"]

_VALUES = [2.0, 7.0, 12.0]
_MINUTE_NS = 60 * 1_000_000_000


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _varint(buf: bytes, pos: int) -> tuple[int, int]:
    shift = result = 0
    while True:
        if pos >= len(buf):
            raise ValueError("truncated varint")
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, pos
        shift += 7


def _fields(buf: bytes) -> list[tuple[int, object]]:
    """Every (field number, value) of one protobuf message; LEN values stay bytes."""
    out: list[tuple[int, object]] = []
    pos = 0
    while pos < len(buf):
        key, pos = _varint(buf, pos)
        num, wire = key >> 3, key & 7
        if wire == 0:
            val, pos = _varint(buf, pos)
        elif wire == 1:
            val, pos = buf[pos:pos + 8], pos + 8
        elif wire == 2:
            size, pos = _varint(buf, pos)
            val, pos = buf[pos:pos + size], pos + size
        elif wire == 5:
            val, pos = buf[pos:pos + 4], pos + 4
        else:
            raise ValueError(f"unsupported wire type {wire}")
        out.append((num, val))
    return out


def _sub(msg: bytes, num: int) -> list:
    return [v for n, v in _fields(msg) if n == num]


def _requests(body: bytes) -> list[bytes]:
    """Split an object into its varint-length-prefixed ExportMetricsServiceRequest messages."""
    out, pos = [], 0
    while pos < len(body):
        size, pos = _varint(body, pos)
        out.append(body[pos:pos + size])
        pos += size
    return out


def _points(body: bytes) -> list[dict]:
    """Each DoubleSummary data point of the object, with its metric and resource context."""
    found = []
    for req in _requests(body):
        for rm in _sub(req, 1):
            resource = {}
            for res in _sub(rm, 1):
                for kv in _sub(res, 1):
                    any_value = _sub(kv, 2)
                    texts = _sub(any_value[0], 1) if any_value else []
                    resource[_sub(kv, 1)[0].decode()] = texts[0].decode() if texts else None
            for ilm in _sub(rm, 2):
                for metric in _sub(ilm, 2):
                    name = _sub(metric, 1)[0].decode()
                    units = _sub(metric, 3)
                    for summary in _sub(metric, 11):
                        for dp in _sub(summary, 1):
                            labels = {}
                            for kv in _sub(dp, 1):
                                labels[_sub(kv, 1)[0].decode()] = _sub(kv, 2)[0].decode()
                            quantiles = {}
                            for q in _sub(dp, 6):
                                parts = dict(_fields(q))
                                quantiles[struct.unpack("<d", parts.get(1, bytes(8)))[0]] = (
                                    struct.unpack("<d", parts.get(2, bytes(8)))[0]
                                )
                            found.append({
                                "name": name,
                                "unit": units[0].decode() if units else "",
                                "resource": resource,
                                "labels": labels,
                                "start": struct.unpack("<Q", _sub(dp, 2)[0])[0],
                                "time": struct.unpack("<Q", _sub(dp, 3)[0])[0],
                                "count": struct.unpack("<Q", _sub(dp, 4)[0])[0],
                                "sum": struct.unpack("<d", _sub(dp, 5)[0])[0],
                                "quantiles": quantiles,
                                "attributes_field": len(_sub(dp, 7)),
                            })
    return found


def _role(iam, ctx, prefix: str, principal: str, actions: list[str], resource: str) -> str:
    name = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {"Version": "2012-10-17",
              "Statement": [{"Effect": "Allow", "Action": actions, "Resource": resource}]}
    iam.put_role_policy(RoleName=name, PolicyName="delivery", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="delivery"), "NoSuchEntity"))
    return arn


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": o["Key"], "VersionId": o["VersionId"]}
                  for o in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed})
    s3.delete_bucket(Bucket=bucket)


def _delete_delivery_stream(fh, name: str) -> None:
    fh.delete_delivery_stream(DeliveryStreamName=name)
    for _ in range(60):
        try:
            fh.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"delivery stream {name!r} still present after its delete")


def _create_delivery_stream(fh, name: str, role_arn: str, bucket_arn: str) -> str:
    """Create a direct-put stream to S3, retrying while the new role propagates."""
    for attempt in range(10):
        try:
            return fh.create_delivery_stream(
                DeliveryStreamName=name, DeliveryStreamType="DirectPut",
                ExtendedS3DestinationConfiguration={
                    "RoleARN": role_arn, "BucketARN": bucket_arn, "Prefix": "otel07/",
                    "BufferingHints": {"SizeInMBs": 1, "IntervalInSeconds": 0},
                },
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )["DeliveryStreamARN"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidArgumentException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _wait_active(fh, name: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        desc = fh.describe_delivery_stream(DeliveryStreamName=name)["DeliveryStreamDescription"]
        status = desc["DeliveryStreamStatus"]
        if status == "ACTIVE":
            return
        assert status == "CREATING", f"delivery stream {name!r} reached {status!r}, not ACTIVE"
        assert time.monotonic() < deadline, f"delivery stream {name!r} still {status!r}"
        time.sleep(2)


# timing:real-time — metric: 60 s https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch-metric-streams-formats-opentelemetry-translation.html
@tags("axis:happy-path", "cap:c2", "cap:c4", "cap:c6", "concern:data-plane",
      "concern:representation", "concern:metrics", "plane:data", "dp:api", "timing:real-time")
def run(ctx) -> None:
    """An opentelemetry0.7 metric stream lands length-prefixed requests whose DoubleSummary point
    carries string labels, the one-minute interval holding the put, and its count, sum, min and max.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch-metric-streams-formats-opentelemetry.html
    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch-metric-streams-formats-opentelemetry-translation.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    fh = ctx.client("firehose")
    cw = ctx.client("cloudwatch")

    bucket = ctx.unique_name("sim2real-xsvc-otel07-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    bucket_arn = f"arn:aws:s3:::{bucket}"

    fh_role = _role(iam, ctx, "sim2real-xsvc-otel07-fh-", "firehose.amazonaws.com",
                    ["s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket",
                     "s3:AbortMultipartUpload"], [bucket_arn, f"{bucket_arn}/*"])
    stream = ctx.unique_name("sim2real-xsvc-otel07-ds-")
    stream_arn = _create_delivery_stream(fh, stream, fh_role, bucket_arn)
    ctx.on_cleanup(_teardown(lambda: _delete_delivery_stream(fh, stream),
                             "ResourceNotFoundException"))
    _wait_active(fh, stream, min(300.0, (ctx.time_left() or 900.0) - 60))

    ms_role = _role(iam, ctx, "sim2real-xsvc-otel07-ms-", "streams.metrics.cloudwatch.amazonaws.com",
                    ["firehose:PutRecord", "firehose:PutRecordBatch"], stream_arn)
    namespace = ctx.unique_name("sim2real-xsvc-otel07-ns-")
    ms_name = ctx.unique_name("sim2real-xsvc-otel07-ms-")
    ms_arn = cw.put_metric_stream(
        Name=ms_name, IncludeFilters=[{"Namespace": namespace}], FirehoseArn=stream_arn,
        RoleArn=ms_role, OutputFormat="opentelemetry0.7",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Arn"]
    ctx.on_cleanup(_teardown(lambda: cw.delete_metric_stream(Name=ms_name), "ResourceNotFound"))
    got = cw.get_metric_stream(Name=ms_name)
    assert (got["OutputFormat"], got["State"]) == ("opentelemetry0.7", "running"), (
        f"metric stream reads back {got['OutputFormat']!r} / {got['State']!r}"
    )

    seen_keys: set[str] = set()
    points: list[dict] = []

    def collect() -> None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix="otel07/"):
            for obj in page.get("Contents", []):
                if obj["Key"] in seen_keys:
                    continue
                seen_keys.add(obj["Key"])
                body = s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read()
                points.extend(_points(body))

    def mine(metric: str) -> list[dict]:
        return [p for p in points if p["labels"].get("MetricName") == metric
                and p["labels"].get("Namespace") == namespace]

    # A just-started stream may drop its first minutes, so a warm-up metric is put until it lands;
    # the graded datum is put once, after the stream is proven to deliver.
    deadline = time.monotonic() + min(600.0, (ctx.time_left() or 900.0) - 240)
    puts = 0
    while not mine("warmup"):
        if puts < 30:
            cw.put_metric_data(Namespace=namespace, MetricData=[{
                "MetricName": "warmup", "Value": 1.0, "Unit": "Count"}])
            puts += 1
        assert time.monotonic() < deadline, (
            f"no warm-up datapoint reached the bucket after {puts} puts; "
            f"{len(seen_keys)} object(s) held {len(points)} point(s)"
        )
        time.sleep(10)  # poll-interval: one stream update a minute; 2 s reads would waste calls
        collect()

    ts = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    if ts.second == 0:
        ts -= dt.timedelta(seconds=1)
    cw.put_metric_data(Namespace=namespace, MetricData=[{
        "MetricName": "graded", "Dimensions": [{"Name": "Shard", "Value": "blue"}],
        "Timestamp": ts, "Values": _VALUES, "Counts": [1.0] * len(_VALUES), "Unit": "Seconds"}])

    deadline = time.monotonic() + min(420.0, (ctx.time_left() or 900.0) - 90)
    while not mine("graded"):
        assert time.monotonic() < deadline, (
            f"the graded datum never reached the bucket; metrics seen: "
            f"{sorted({p['name'] for p in points})!r}"
        )
        time.sleep(10)  # poll-interval: one stream update a minute; 2 s reads would waste calls
        collect()

    graded = mine("graded")
    ts_ns = int(ts.timestamp()) * 1_000_000_000
    start_ns = ts_ns - ts_ns % _MINUTE_NS
    first = graded[0]
    assert first["name"] == f"amazonaws.com/{namespace}/graded", (
        f"metric name is {first['name']!r}, expected the amazonaws.com/<namespace>/<name> form"
    )
    assert first["labels"] == {"Namespace": namespace, "MetricName": "graded", "Shard": "blue"}, (
        f"string labels are {first['labels']!r}"
    )
    assert first["attributes_field"] == 0, (
        f"the 0.7 data point carries {first['attributes_field']} 1.0-style attributes"
    )
    assert first["unit"] == "s", f"unit Seconds was translated to {first['unit']!r}, expected 's'"
    assert (first["start"], first["time"]) == (start_ns, start_ns + _MINUTE_NS), (
        f"interval is ({first['start']}, {first['time']}], expected the one minute "
        f"({start_ns}, {start_ns + _MINUTE_NS}] holding the put at {ts_ns}"
    )
    assert (first["count"], first["sum"]) == (len(_VALUES), sum(_VALUES)), (
        f"count/sum are {first['count']!r}/{first['sum']!r}, expected {len(_VALUES)}/{sum(_VALUES)}"
    )
    assert (first["quantiles"].get(0.0), first["quantiles"].get(1.0)) == (min(_VALUES), max(_VALUES)), (
        f"quantiles are {first['quantiles']!r}, expected 0.0 -> {min(_VALUES)} and 1.0 -> {max(_VALUES)}"
    )
    assert first["resource"] == {
        "cloud.provider": "aws", "cloud.account.id": ctx.account, "cloud.region": ctx.region,
        "aws.exporter.arn": ms_arn,
    }, f"resource attributes are {sorted(first['resource'])!r} with unexpected values"
    assert all(p == first for p in graded), (
        f"{len(graded)} deliveries of the one graded minute differ from each other"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
