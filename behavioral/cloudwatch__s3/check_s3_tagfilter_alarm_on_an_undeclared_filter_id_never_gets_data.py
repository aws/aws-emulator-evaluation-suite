"""s3-tagfilter-alarm-on-an-undeclared-filter-id-never-gets-data."""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-tagfilter-alarm-on-an-undeclared-filter-id-never-gets-data"
GROUP = "alarm-on-filter-metric"
SERVICES = ["cloudwatch", "s3"]

_DECLARED = "ImportantPrefix"
_UNDECLARED = "NoSuchFilter"
_PREFIX = "important/"
#: S3 request metrics begin about 15 minutes after a configuration is added.
_FIRST_DATA_TIMEOUT_S = 1500.0


# timing:real-time — metric: 60 s https://docs.aws.amazon.com/AmazonS3/latest/userguide/metrics-dimensions.html
@tags("axis:negative-delivery", "cap:c2", "concern:data-plane", "concern:metrics", "dp:api",
      "plane:data", "timing:real-time")
def run(ctx) -> None:
    """S3 publishes request metrics only under a FilterId a metrics configuration declares: with
    traffic flowing, the alarm on the declared id reaches ALARM while its twin on an undeclared id
    stays INSUFFICIENT_DATA and that id never appears in ListMetrics, so an alarm can be dead.
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/metrics-configurations.html
    """
    s3 = ctx.client("s3")
    cw = ctx.client("cloudwatch")
    since = datetime.now(timezone.utc) - timedelta(minutes=5)
    bucket = _bucket(ctx, s3, "undecl")
    s3.put_bucket_metrics_configuration(
        Bucket=bucket, Id=_DECLARED,
        MetricsConfiguration={"Id": _DECLARED, "Filter": {"Prefix": _PREFIX}})
    ids = sorted(c["Id"] for c in s3.list_bucket_metrics_configurations(Bucket=bucket)
                 ["MetricsConfigurationList"])
    assert ids == [_DECLARED], f"the bucket must declare only {_DECLARED!r}, it lists {ids!r}"

    alarms = {fid: _alarm(ctx, cw, bucket, fid) for fid in (_DECLARED, _UNDECLARED)}

    def states() -> dict:
        found = cw.describe_alarms(AlarmNames=list(alarms.values()))["MetricAlarms"]
        by_name = {a["AlarmName"]: a["StateValue"] for a in found}
        return {fid: by_name[name] for fid, name in alarms.items()}

    # Positive control on the same wiring: traffic under the prefix drives the declared alarm.
    final = _poll_until(states, lambda s: s[_DECLARED] == "ALARM",
                        timeout_s=_FIRST_DATA_TIMEOUT_S, interval_s=60.0,
                        description=f"the alarm on FilterId {_DECLARED} reached ALARM",
                        on_iteration=lambda: _traffic(s3, bucket, [_PREFIX]))
    assert final[_UNDECLARED] == "INSUFFICIENT_DATA", (
        f"the alarm on the undeclared FilterId must have no data while the declared twin is in "
        f"ALARM; states {final!r}"
    )
    declared_points = _datapoints(cw, bucket, _DECLARED, since)
    assert declared_points and max(declared_points.values()) > 0, (
        f"the declared FilterId must carry AllRequests datapoints, got {declared_points!r}"
    )
    assert _datapoints(cw, bucket, _UNDECLARED, since) == {}, (
        f"S3 must publish nothing under the undeclared FilterId, got "
        f"{_datapoints(cw, bucket, _UNDECLARED, since)!r}"
    )
    seen = _filter_ids(cw, bucket)
    assert seen == {_DECLARED}, (
        f"ListMetrics must list only the declared FilterId for the bucket, got {sorted(seen)!r}"
    )


def _alarm(ctx, cw, bucket: str, filter_id: str) -> str:
    """An AllRequests Sum > 0 alarm on [BucketName, FilterId]; its delete is registered first."""
    name = ctx.unique_name("sim2real-tfa-undecl-")
    ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=[name]))
    cw.put_metric_alarm(
        AlarmName=name, Namespace="AWS/S3", MetricName="AllRequests", Statistic="Sum", Period=60,
        EvaluationPeriods=1, Threshold=0.0, ComparisonOperator="GreaterThanThreshold",
        TreatMissingData="missing",
        Dimensions=[{"Name": "BucketName", "Value": bucket},
                    {"Name": "FilterId", "Value": filter_id}],
        Tags=[{"Key": "sim2real", "Value": CHECK}])
    return name


def _bucket(ctx, s3, label: str) -> str:
    """A fresh tagged bucket in ctx.region; its teardown empties it and raises on failure."""
    name = ctx.unique_name(f"sim2real-tfa-{label}-")
    kwargs: dict = {"Bucket": name}
    # Transport fork only: us-east-1 is the one region whose CreateBucket must omit a
    # LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _empty_and_delete_bucket(s3, name: str) -> None:
    """Delete every object version and delete marker, then the bucket; NoSuchBucket means gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=name, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _traffic(s3, bucket: str, prefixes) -> None:
    """One small burst of requests under each prefix: a PUT, a GET and a LIST."""
    for prefix in prefixes:
        key = f"{prefix}obj"
        s3.put_object(Bucket=bucket, Key=key, Body=b"sim2real")
        s3.get_object(Bucket=bucket, Key=key)["Body"].read()
        s3.list_objects_v2(Bucket=bucket, Prefix=prefix)


def _datapoints(cw, bucket: str, filter_id: str, since: datetime) -> dict:
    """{minute: AllRequests Sum} on exactly [BucketName, FilterId] from *since* to now."""
    points = cw.get_metric_statistics(
        Namespace="AWS/S3", MetricName="AllRequests",
        Dimensions=[{"Name": "BucketName", "Value": bucket},
                    {"Name": "FilterId", "Value": filter_id}],
        StartTime=since, EndTime=datetime.now(timezone.utc) + timedelta(minutes=5),
        Period=60, Statistics=["Sum"],
    )["Datapoints"]
    return {p["Timestamp"]: p["Sum"] for p in points}


def _filter_ids(cw, bucket: str) -> set[str]:
    """Every FilterId the AWS/S3 namespace lists for this bucket."""
    out: set[str] = set()
    for page in cw.get_paginator("list_metrics").paginate(
            Namespace="AWS/S3", Dimensions=[{"Name": "BucketName", "Value": bucket}]):
        for m in page["Metrics"]:
            out |= {d["Value"] for d in m["Dimensions"] if d["Name"] == "FilterId"}
    return out


def _poll_until(probe, predicate, *, timeout_s, interval_s, description, on_iteration=None):
    """Poll probe() until predicate(result), calling on_iteration between reads; raises on the
    deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"{description} did not happen within {timeout_s}s; last observation {last!r}"
            )
        if on_iteration is not None:
            on_iteration()
        time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
