"""s3-tagfilter-deleted-metrics-configuration-stops-its-filter-series."""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-tagfilter-deleted-metrics-configuration-stops-its-filter-series"
GROUP = "alarm-on-filter-metric"
SERVICES = ["cloudwatch", "s3"]

_GONE, _KEPT = "ImportantPrefix", "EntireBucket"
_PREFIXES = ("important/", "other/")
#: S3 request metrics begin about 15 minutes after a configuration is added.
_FIRST_DATA_TIMEOUT_S = 1500.0
#: Minutes the kept series must report past the deleted series' last datapoint.
_QUIET_MINUTES = 3


# timing:real-time — metric: 60 s https://docs.aws.amazon.com/AmazonS3/latest/userguide/metrics-dimensions.html
@tags("axis:negative-delivery", "cap:c2", "concern:data-plane", "concern:metrics", "dp:api",
      "plane:data", "timing:real-time")
def run(ctx) -> None:
    """Deleting a bucket metrics configuration stops S3 publishing its FilterId series while a
    sibling configuration on the same traffic keeps reporting, so an alarm left on the deleted
    filter goes quiet rather than tracking requests.
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/metrics-configurations.html
    """
    s3 = ctx.client("s3")
    cw = ctx.client("cloudwatch")
    since = datetime.now(timezone.utc) - timedelta(minutes=5)
    bucket = _bucket(ctx, s3, "orph")
    s3.put_bucket_metrics_configuration(Bucket=bucket, Id=_KEPT, MetricsConfiguration={"Id": _KEPT})
    s3.put_bucket_metrics_configuration(
        Bucket=bucket, Id=_GONE, MetricsConfiguration={"Id": _GONE, "Filter": {"Prefix": "important/"}})

    def burst() -> None:
        _traffic(s3, bucket, _PREFIXES)

    def both() -> dict:
        return {fid: _datapoints(cw, bucket, fid, since) for fid in (_GONE, _KEPT)}

    # Positive control: both series carry the traffic before anything is deleted.
    _poll_until(both, lambda d: all(d[f] and max(d[f].values()) > 0 for f in d),
                timeout_s=_FIRST_DATA_TIMEOUT_S, interval_s=60.0,
                description="both FilterId series report AllRequests", on_iteration=burst)

    s3.delete_bucket_metrics_configuration(Bucket=bucket, Id=_GONE)
    got = _error(lambda: s3.get_bucket_metrics_configuration(Bucket=bucket, Id=_GONE))
    assert got == ("NoSuchConfiguration", "The specified configuration does not exist."), (
        f"reading the deleted metrics configuration was answered {got!r}"
    )
    left = [c["Id"] for c in s3.list_bucket_metrics_configurations(Bucket=bucket)
            ["MetricsConfigurationList"]]
    assert left == [_KEPT], f"only {_KEPT!r} may remain on the bucket, it lists {left!r}"

    def quiet(d: dict) -> bool:
        last_gone = max(d[_GONE])
        return sum(1 for ts, v in d[_KEPT].items() if ts > last_gone and v > 0) >= _QUIET_MINUTES

    final = _poll_until(both, quiet, timeout_s=_FIRST_DATA_TIMEOUT_S, interval_s=60.0,
                        description=(f"{_KEPT} reports {_QUIET_MINUTES} minutes of traffic past "
                                     f"{_GONE}'s last datapoint"), on_iteration=burst)
    last_gone = max(final[_GONE])
    later = sorted(ts for ts, v in final[_KEPT].items() if ts > last_gone and v > 0)
    assert len(later) >= _QUIET_MINUTES, (
        f"the kept series must keep counting the same traffic after {_GONE} stopped; minutes "
        f"after {last_gone.isoformat()}: {[t.isoformat() for t in later]!r}"
    )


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


def _error(fn) -> tuple[str, str]:
    """(code, message) fn() raises; raises itself when the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded where real AWS refuses it")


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
