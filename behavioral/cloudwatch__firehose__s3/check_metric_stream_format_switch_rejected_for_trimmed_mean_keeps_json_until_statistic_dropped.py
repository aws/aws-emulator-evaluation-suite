"""metric-stream-format-switch-rejected-for-trimmed-mean-keeps-json-until-statistic-dropped."""
from __future__ import annotations

import json
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metric-stream-format-switch-rejected-for-trimmed-mean-keeps-json-until-statistic-dropped"
GROUP = "metric-stream-format"
SERVICES = ["cloudwatch", "firehose", "s3"]

_TRIMMED = "TM(10%:90%)"
_PREFIX = "switch/"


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the format switch was accepted: {result!r}")


def _uvarint(buf: bytes, pos: int) -> tuple[int, int]:
    value = shift = 0
    while True:
        byte = buf[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if byte < 0x80:
            return value, pos
        shift += 7


def _message(buf: bytes) -> dict[int, list]:
    """A protobuf message as field number -> values; length-delimited values stay bytes."""
    fields: dict[int, list] = {}
    pos = 0
    while pos < len(buf):
        tag, pos = _uvarint(buf, pos)
        kind = tag & 7
        if kind == 0:
            value, pos = _uvarint(buf, pos)
        elif kind == 1:
            value, pos = buf[pos:pos + 8], pos + 8
        elif kind == 5:
            value, pos = buf[pos:pos + 4], pos + 4
        elif kind == 2:
            size, pos = _uvarint(buf, pos)
            value, pos = buf[pos:pos + size], pos + size
        else:
            raise ValueError(f"wire type {kind} in a metric stream record")
        fields.setdefault(tag >> 3, []).append(value)
    return fields


def _otel10_points(request: bytes) -> list[dict]:
    """Summary data points of one OpenTelemetry 1.0 ExportMetricsServiceRequest."""
    points = []
    for resource_metrics in _message(request).get(1, []):
        for scope in _message(resource_metrics).get(2, []):
            for metric in _message(scope).get(2, []):
                m = _message(metric)
                for summary in m.get(11, []):
                    for raw in _message(summary).get(1, []):
                        dp = _message(raw)
                        attrs = {}
                        for kv in dp.get(7, []):
                            pair = _message(kv)
                            any_value = _message(pair[2][0]) if 2 in pair else {}
                            text = any_value.get(1, [b""])[0]
                            attrs[pair[1][0].decode()] = text.decode() if isinstance(text, bytes) else text
                        quantiles = {}
                        for q in dp.get(6, []):
                            qv = _message(q)
                            quantiles[struct.unpack("<d", qv.get(1, [bytes(8)])[0])[0]] = (
                                struct.unpack("<d", qv.get(2, [bytes(8)])[0])[0])
                        points.append({
                            "name": m[1][0].decode(), "attributes": attrs,
                            "count": struct.unpack("<Q", dp[4][0])[0],
                            "sum": struct.unpack("<d", dp[5][0])[0], "quantiles": quantiles,
                        })
    return points


def _records(body: bytes) -> tuple[list[dict], list[dict]]:
    """(JSON records, OpenTelemetry 1.0 points) of an object that may hold either framing."""
    json_records, otel_points = [], []
    pos = 0
    while pos < len(body):
        if body[pos:pos + 1] in (b"\n", b"\r", b" "):
            pos += 1
        elif body[pos:pos + 1] == b"{":
            end = body.find(b"\n", pos)
            end = len(body) if end < 0 else end
            json_records.append(json.loads(body[pos:end]))
            pos = end
        else:
            size, pos = _uvarint(body, pos)
            otel_points.extend(_otel10_points(body[pos:pos + size]))
            pos += size
    return json_records, otel_points


def _make_role(iam, ctx, prefix: str, service: str, actions: list[str], resources) -> str:
    name = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17",
             "Statement": [{"Effect": "Allow", "Action": actions, "Resource": resources}]}
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"), "NoSuchEntity"))
    return arn


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _drop_delivery_stream(fh, name: str) -> None:
    fh.delete_delivery_stream(DeliveryStreamName=name)
    for _ in range(60):
        try:
            fh.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"delivery stream {name!r} did not go away after its delete")


# timing:real-time — metric: 60 s https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch-Metric-Streams.html
@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:data-plane",
      "concern:metrics", "plane:control", "plane:data", "dp:api", "timing:real-time")
def run(ctx) -> None:
    """Switching a json stream with a trimmed-mean statistic to opentelemetry1.0 is refused and json
    delivery goes on; once the statistic is dropped the same switch lands later data as OTLP 1.0.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch-metric-streams-operation.html
    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch-metric-streams-formats-opentelemetry-translation-100.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    fh = ctx.client("firehose")
    cw = ctx.client("cloudwatch")

    bucket = ctx.unique_name("sim2real-xsvc-fmtsw-")
    params = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    bucket_arn = f"arn:aws:s3:::{bucket}"

    writer = _make_role(iam, ctx, "sim2real-xsvc-fmtsw-w-", "firehose.amazonaws.com",
                        ["s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket",
                         "s3:AbortMultipartUpload"], [bucket_arn, f"{bucket_arn}/*"])
    ds = ctx.unique_name("sim2real-xsvc-fmtsw-ds-")
    config = {"RoleARN": writer, "BucketARN": bucket_arn, "Prefix": _PREFIX,
              "BufferingHints": {"SizeInMBs": 1, "IntervalInSeconds": 0}}
    for attempt in range(10):
        try:
            ds_arn = fh.create_delivery_stream(
                DeliveryStreamName=ds, DeliveryStreamType="DirectPut",
                ExtendedS3DestinationConfiguration=config,
                Tags=[{"Key": "sim2real", "Value": CHECK}])["DeliveryStreamARN"]
            break
        except ClientError as exc:
            # A just-created role is refused until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidArgumentException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: _drop_delivery_stream(fh, ds), "ResourceNotFoundException"))
    until = time.monotonic() + 300
    while (status := fh.describe_delivery_stream(DeliveryStreamName=ds)[
            "DeliveryStreamDescription"]["DeliveryStreamStatus"]) != "ACTIVE":
        assert status == "CREATING" and time.monotonic() < until, (
            f"delivery stream is {status!r}, expected it to become ACTIVE")
        time.sleep(2)

    pusher = _make_role(iam, ctx, "sim2real-xsvc-fmtsw-p-", "streams.metrics.cloudwatch.amazonaws.com",
                        ["firehose:PutRecord", "firehose:PutRecordBatch"], ds_arn)
    ns = ctx.unique_name("sim2real-xsvc-fmtsw-ns-")
    name = ctx.unique_name("sim2real-xsvc-fmtsw-ms-")
    stats = [{"IncludeMetrics": [{"Namespace": ns, "MetricName": "trimmed"}],
              "AdditionalStatistics": [_TRIMMED]}]
    stream = {"Name": name, "IncludeFilters": [{"Namespace": ns}], "FirehoseArn": ds_arn,
              "RoleArn": pusher}
    cw.put_metric_stream(**stream, OutputFormat="json", StatisticsConfigurations=stats,
                         Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: cw.delete_metric_stream(Name=name), "ResourceNotFound"))

    read: set[str] = set()
    landed_json: list[dict] = []
    landed_otel: list[dict] = []

    def pull() -> None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=_PREFIX):
            for obj in page.get("Contents", []):
                if obj["Key"] not in read:
                    read.add(obj["Key"])
                    as_json, as_otel = _records(s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read())
                    landed_json.extend(r for r in as_json if r.get("namespace") == ns)
                    landed_otel.extend(p for p in as_otel if p["attributes"].get("Namespace") == ns)

    def await_metric(metric: str, value: float, landed, pick, budget_s: float) -> list:
        """Put ``metric`` until a record of it lands in ``landed``; a fresh stream may drop minutes."""
        deadline = time.monotonic() + budget_s
        puts = 0
        while not (got := [r for r in landed if pick(r) == metric]):
            assert time.monotonic() < deadline, (
                f"{metric!r} never landed after {puts} puts; {len(landed_json)} json record(s), "
                f"{len(landed_otel)} OTLP point(s) of the namespace"
            )
            if puts < 25:
                cw.put_metric_data(Namespace=ns, MetricData=[
                    {"MetricName": metric, "Value": value, "Unit": "Count"}])
                puts += 1
            time.sleep(10)  # poll-interval: the stream exports once a minute; 2 s reads waste calls
            pull()
        return got

    trimmed = await_metric("trimmed", 4.0, landed_json, lambda r: r["metric_name"],
                           min(420.0, (ctx.time_left() or 900.0) - 420))
    assert all(r["value"].get(_TRIMMED) == 4.0 for r in trimmed), (
        f"json records carry values {[r['value'] for r in trimmed]!r}, expected {_TRIMMED} = 4.0"
    )

    code, msg = _refusal(lambda: cw.put_metric_stream(
        **stream, OutputFormat="opentelemetry1.0", StatisticsConfigurations=stats))
    assert (code, msg) == ("InvalidParameterValue",
                           f"Unsupported statistic {_TRIMMED} for selected OutputFormat"), (
        f"the refused switch answered {code!r}: {msg!r}"
    )
    kept = cw.get_metric_stream(Name=name)
    assert (kept["OutputFormat"], kept["State"], kept["StatisticsConfigurations"]) == (
        "json", "running", stats), (
        f"after the refusal the stream reads {kept['OutputFormat']!r} / {kept['State']!r} / "
        f"{kept['StatisticsConfigurations']!r}"
    )
    after_refusal = await_metric("after-refusal", 5.0, landed_json, lambda r: r["metric_name"],
                                 min(300.0, (ctx.time_left() or 900.0) - 330))
    assert all(r["value"]["max"] == 5.0 for r in after_refusal), (
        f"json records after the refusal carry {[r['value'] for r in after_refusal]!r}"
    )
    assert landed_otel == [], f"{len(landed_otel)} OTLP point(s) landed while the switch was refused"

    cw.put_metric_stream(**stream, OutputFormat="opentelemetry1.0")
    switched = cw.get_metric_stream(Name=name)
    assert (switched["OutputFormat"], switched["State"],
            switched.get("StatisticsConfigurations", [])) == ("opentelemetry1.0", "running", []), (
        f"the permitted switch reads back {switched['OutputFormat']!r} / {switched['State']!r} / "
        f"{switched.get('StatisticsConfigurations')!r}"
    )
    converted = await_metric("after-switch", 6.0, landed_otel,
                             lambda p: p["attributes"].get("MetricName"),
                             min(360.0, (ctx.time_left() or 900.0) - 60))
    for point in converted:
        assert point["name"] == f"amazonaws.com/{ns}/after-switch", (
            f"OTLP metric name is {point['name']!r}")
        assert point["count"] >= 1 and point["sum"] == 6.0 * point["count"], (
            f"OTLP point count/sum are {point['count']!r}/{point['sum']!r} for repeated 6.0 puts")
        assert (point["quantiles"].get(0.0), point["quantiles"].get(1.0)) == (6.0, 6.0), (
            f"OTLP point quantiles are {point['quantiles']!r}, expected min and max 6.0")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
