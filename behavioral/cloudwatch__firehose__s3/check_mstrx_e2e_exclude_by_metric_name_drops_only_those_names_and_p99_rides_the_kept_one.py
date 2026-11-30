"""mstrx-e2e-exclude-by-metric-name-drops-only-those-names-and-p99-rides-the-kept-one."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "mstrx-e2e-exclude-by-metric-name-drops-only-those-names-and-p99-rides-the-kept-one"
GROUP = "metric-stream-delivery"
SERVICES = ["cloudwatch", "firehose", "s3"]

#: Metric streams start exporting within a few minutes and Firehose buffers 60 s; the first object
#: carrying our namespace typically lands in 3-6 min. The deadline is sized for the tail.
_DELIVERY_DEADLINE_S = 900
_SETTLE_DEADLINE_S = 300
_PREFIX = "metrics/"

#: The scenario's exclude filter names five AWS/EC2 metrics and leaves the rest of AWS/EC2 streaming.
#: AWS/EC2 cannot be published to, so the same shape is rebuilt in a unique custom namespace: two
#: names excluded, two kept, and the p99 statistics configuration on one kept name.
_EXCLUDED = ("CPUUtilization", "NetworkIn")
_KEPT_WITH_P99 = "DiskReadBytes"
_KEPT_PLAIN = "DiskWriteBytes"


# timing:real-time — buffer: 60 s https://docs.aws.amazon.com/firehose/latest/dev/buffering-hints.html
@tags("axis:negative-delivery", "concern:data-plane", "concern:e2e", "concern:eventing",
      "plane:data", "dp:api", "cap:c1", "timing:real-time")
def run(ctx) -> None:
    """A metric-stream exclude filter drops exactly the named metrics from the Firehose -> S3 export
    and keeps the namespace's others; the p99 statistics configuration adds p99 to its one metric.
    """
    cw = ctx.client("cloudwatch")
    s3 = ctx.client("s3")
    tok = ctx.unique_name("sim2real-mstrx-e2e-")
    namespace = f"Sim2Real/{tok}"

    bucket = tok
    kwargs = {"Bucket": bucket}
    # Region literal: us-east-1 is the one region CreateBucket refuses a LocationConstraint for.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket, tok))

    fh_role = _role(ctx, f"{tok}-fh", "firehose.amazonaws.com", [
        {"Effect": "Allow", "Action": ["s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket",
                                       "s3:AbortMultipartUpload", "s3:ListBucketMultipartUploads",
                                       "s3:GetObject"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}])
    fh_arn = _delivery_stream(ctx, tok, bucket, fh_role)
    ms_role = _role(ctx, f"{tok}-ms", "streams.metrics.cloudwatch.amazonaws.com", [
        {"Effect": "Allow", "Action": ["firehose:PutRecord", "firehose:PutRecordBatch"],
         "Resource": [fh_arn]}])

    stream = tok
    ctx.on_cleanup(lambda: _quiet(lambda: cw.delete_metric_stream(Name=stream)))
    cw.put_metric_stream(
        Name=stream, FirehoseArn=fh_arn, RoleArn=ms_role, OutputFormat="json",
        ExcludeFilters=[{"Namespace": namespace, "MetricNames": list(_EXCLUDED)}],
        StatisticsConfigurations=[{"IncludeMetrics": [{"Namespace": namespace,
                                                       "MetricName": _KEPT_WITH_P99}],
                                   "AdditionalStatistics": ["p99"]}],
    )
    assert cw.get_metric_stream(Name=stream).get("State") == "running", "the stream did not start running"

    names = (*_EXCLUDED, _KEPT_WITH_P99, _KEPT_PLAIN)
    seen: dict[str, list[dict]] = {}
    read: set[str] = set()

    def publish_and_collect() -> dict[str, list[dict]]:
        # Re-publish every round: a datapoint published before the exporter started is not replayed.
        cw.put_metric_data(Namespace=namespace, MetricData=[
            {"MetricName": n, "Values": [float(v) for v in range(1, 101)], "Unit": "Count"} for n in names])
        for rec in _new_records(s3, bucket, read):
            if rec.get("namespace") == namespace:
                seen.setdefault(rec.get("metric_name"), []).append(rec)
        return seen

    # Positive control first: BOTH kept names must arrive. The poll exits on the positives only, so
    # it cannot be the thing that makes the negative below pass.
    _poll(publish_and_collect, lambda s: _KEPT_WITH_P99 in s and _KEPT_PLAIN in s,
          timeout_s=_DELIVERY_DEADLINE_S, interval_s=20.0,
          description=f"records for {_KEPT_WITH_P99} and {_KEPT_PLAIN} delivered to s3://{bucket}/{_PREFIX}")

    # Absence window: keep publishing and reading until one more object has landed after the
    # positives, so a batch carrying the excluded names would have been read by now.
    objects_at_positive = len(read)
    _poll(lambda: (publish_and_collect(), len(read))[1], lambda n: n > objects_at_positive,
          timeout_s=_SETTLE_DEADLINE_S, interval_s=20.0,
          description="one more delivered object after the positive control")

    leaked = sorted(set(seen) & set(_EXCLUDED))
    assert leaked == [], (
        f"metric names the exclude filter lists were delivered anyway: {leaked!r} "
        f"({ {n: len(seen[n]) for n in leaked}!r} records)"
    )
    assert sorted(seen) == sorted([_KEPT_WITH_P99, _KEPT_PLAIN]), (
        f"exactly the two unlisted names must be delivered from {namespace!r}; got {sorted(seen)!r}"
    )
    with_p99 = [r["value"] for r in seen[_KEPT_WITH_P99]]
    plain = [r["value"] for r in seen[_KEPT_PLAIN]]
    assert all("p99" in v for v in with_p99), (
        f"every {_KEPT_WITH_P99} record must carry the configured p99; values were {with_p99[:3]!r}"
    )
    assert all("p99" not in v for v in plain), (
        f"{_KEPT_PLAIN} has no statistics configuration and must carry no p99; values were {plain[:3]!r}"
    )
    assert all({"max", "min", "sum", "count"} <= set(v) for v in with_p99 + plain), (
        f"every json record must carry max/min/sum/count; got {(with_p99 + plain)[:3]!r}"
    )


def _poll(probe, predicate, *, timeout_s, interval_s, description):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _quiet(fn) -> None:
    try:
        fn()
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if (
            not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
        ):
            raise RuntimeError(f"teardown step failed: {exc}") from exc


def _role(ctx, name: str, principal: str, statements: list[dict]) -> str:
    iam = ctx.client("iam")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust))["Role"]["Arn"]

    def _drop() -> None:
        _quiet(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"))
        _quiet(lambda: iam.delete_role(RoleName=name))

    ctx.on_cleanup(_drop)
    iam.put_role_policy(RoleName=name, PolicyName="inline",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}))
    return arn


def _delivery_stream(ctx, name: str, bucket: str, role_arn: str) -> str:
    """Create the Firehose and wait for ACTIVE. Retries ONLY the fresh-role refusal."""
    fh = ctx.client("firehose")
    ctx.on_cleanup(lambda: _delete_delivery_stream(ctx, name))
    deadline = time.monotonic() + 120
    while True:
        try:
            fh.create_delivery_stream(
                DeliveryStreamName=name, DeliveryStreamType="DirectPut",
                ExtendedS3DestinationConfiguration={
                    "RoleARN": role_arn, "BucketARN": f"arn:aws:s3:::{bucket}", "Prefix": _PREFIX,
                    "ErrorOutputPrefix": "errors/",
                    "BufferingHints": {"SizeInMBs": 1, "IntervalInSeconds": 60},
                    "CompressionFormat": "UNCOMPRESSED"})
            break
        except ClientError as exc:
            msg = exc.response["Error"].get("Message") or ""
            if (exc.response["Error"]["Code"] == "InvalidArgumentException" and "assume" in msg
                    and time.monotonic() < deadline):
                time.sleep(5)
                continue
            raise
    desc = _poll(lambda: fh.describe_delivery_stream(DeliveryStreamName=name)["DeliveryStreamDescription"],
                 lambda d: d["DeliveryStreamStatus"] in ("ACTIVE", "CREATING_FAILED"),
                 timeout_s=300, interval_s=5.0, description=f"delivery stream {name} ACTIVE")
    assert desc["DeliveryStreamStatus"] == "ACTIVE", f"delivery stream {name} is {desc['DeliveryStreamStatus']!r}"
    return desc["DeliveryStreamARN"]


def _delete_delivery_stream(ctx, name: str) -> None:
    fh = ctx.client("firehose")
    _quiet(lambda: fh.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True))


def _new_records(s3, bucket: str, read: set[str]) -> list[dict]:
    """Every newline-delimited JSON record in objects under the prefix not read before."""
    out: list[dict] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=_PREFIX):
        for obj in page.get("Contents") or []:
            if obj["Key"] in read:
                continue
            read.add(obj["Key"])
            body = s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read().decode()
            out += [json.loads(line) for line in body.splitlines() if line.strip()]
    return out


def _empty_and_delete_bucket(ctx, bucket: str, delivery_stream: str) -> None:
    """Wait for the Firehose to be gone (it can flush a last object while deleting), then empty
    and delete the bucket."""
    fh = ctx.client("firehose")
    s3 = ctx.client("s3")

    def gone() -> bool:
        try:
            fh.describe_delivery_stream(DeliveryStreamName=delivery_stream)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    try:
        _poll(gone, bool, timeout_s=300, interval_s=2.0, description=f"{delivery_stream} deleted")
    finally:
        try:
            for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
                objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                        for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
                if objs:
                    failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                    if failed:
                        raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
