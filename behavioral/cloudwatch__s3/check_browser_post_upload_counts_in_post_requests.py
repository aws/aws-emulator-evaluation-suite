"""browser-post-upload-counts-in-post-requests."""
from __future__ import annotations

import ssl
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "browser-post-upload-counts-in-post-requests"
GROUP = "metric-emission"
SERVICES = ["cloudwatch", "s3"]

_FILTER_ID = "sim2realpostobject"
#: A new metrics configuration can take up to 15 minutes before CloudWatch tracks it.
_WARMUP_BUDGET_S = 1200.0
_COUNT_BUDGET_S = 600.0
_SAME_MINUTE_BUDGET_S = 120.0
_QUIET_GAP_S = 120
_POSTS = 2


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _https_context(verify) -> ssl.SSLContext:
    """The TLS context http.client builds by default, verifying with ``ctx.http_verify``."""
    if verify is False:
        context = ssl._create_unverified_context()
    else:
        context = ssl.create_default_context(cafile=verify if isinstance(verify, str) and verify else None)
    context.set_alpn_protocols(['http/1.1'])
    if context.post_handshake_auth is not None:
        context.post_handshake_auth = True
    return context


def _post_once(ctx, url: str, fields: dict, payload: bytes) -> tuple[int, str | None]:
    """POST ``fields`` and a file part to ``url``; (status, redirect Location if 307)."""
    boundary = uuid.uuid4().hex
    parts = []
    for k, v in fields.items():
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode())
    parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="f.txt"\r\n'
                 "Content-Type: text/plain\r\n\r\n".encode() + payload + b"\r\n")
    parts.append(f"--{boundary}--\r\n".encode())
    req = urllib.request.Request(url, method="POST", data=b"".join(parts),
                                 headers={"Content-Type": f"multipart/form-data; boundary={boundary}"})
    try:
        with urllib.request.urlopen(req, timeout=60, context=_https_context(ctx.http_verify)) as resp:
            return resp.status, None
    except urllib.error.HTTPError as exc:
        return exc.code, (exc.headers.get("Location") if exc.code == 307 else None)


def _post_form(ctx, url: str, fields: dict, payload: bytes) -> int:
    """POST ``fields`` and a file part to ``url``; the final HTTP status, following one 307."""
    status, location = _post_once(ctx, url, fields, payload)
    if status == 307 and location:
        status, _ = _post_once(ctx, ctx.endpoint_url(location), fields, payload)
    return status


def _sum(cw, bucket: str, metric: str, start: datetime) -> float:
    resp = cw.get_metric_statistics(
        Namespace="AWS/S3", MetricName=metric,
        Dimensions=[{"Name": "BucketName", "Value": bucket}, {"Name": "FilterId", "Value": _FILTER_ID}],
        StartTime=start, EndTime=datetime.now(timezone.utc) + timedelta(minutes=2),
        Period=60, Statistics=["Sum"],
    )
    return sum(p["Sum"] for p in resp["Datapoints"])


def _poll(probe, predicate, timeout_s: float, interval_s: float, what: str):
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not met within {timeout_s}s (last observed: {last!r})")
        time.sleep(interval_s)


# timing:real-time — metric: 60 s https://docs.aws.amazon.com/AmazonS3/latest/userguide/metrics-dimensions.html
@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:metrics", "dp:endpoint", "plane:data",
      "timing:real-time")
def run(ctx) -> None:
    """Browser-form POST uploads count in AWS/S3 PostRequests and AllRequests for a whole-bucket
    request-metrics filter, beside a PutObject positive control in the same minute.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/metrics-dimensions.html
    """
    s3 = ctx.client("s3")
    cw = ctx.client("cloudwatch")
    bucket = ctx.unique_name("sim2real-behav-mpost-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    s3.put_bucket_metrics_configuration(Bucket=bucket, Id=_FILTER_ID, MetricsConfiguration={"Id": _FILTER_ID})
    ctx.on_cleanup(lambda: s3.delete_bucket_metrics_configuration(Bucket=bucket, Id=_FILTER_ID))

    warm_start = datetime.now(timezone.utc) - timedelta(minutes=1)

    def warm() -> float:
        s3.put_object(Bucket=bucket, Key="warmup", Body=b"w")
        return _sum(cw, bucket, "PutRequests", warm_start)

    _poll(warm, lambda n: n >= 1, _WARMUP_BUDGET_S, 30.0, "the filter's PutRequests series appearing")
    time.sleep(_QUIET_GAP_S)

    start = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    s3.put_object(Bucket=bucket, Key="control", Body=b"x")
    for i in range(_POSTS):
        form = s3.generate_presigned_post(bucket, f"posted/{i}.txt", ExpiresIn=600)
        status = _post_form(ctx, form["url"], form["fields"], b"posted-body")
        assert status == 204, f"POST upload {i} was answered {status}, expected 204"
    stored = s3.list_objects_v2(Bucket=bucket, Prefix="posted/").get("KeyCount")
    assert stored == _POSTS, f"{stored} POST-uploaded objects listed, expected {_POSTS}"

    puts = _poll(lambda: _sum(cw, bucket, "PutRequests", start), lambda n: n >= 1,
                 _COUNT_BUDGET_S, 20.0, "PutRequests counting the control PUT")
    assert puts == 1, f"PutRequests over the measured window was {puts}, expected 1"
    posts = _poll(lambda: _sum(cw, bucket, "PostRequests", start), lambda n: n >= _POSTS,
                  _SAME_MINUTE_BUDGET_S, 20.0, f"PostRequests counting the {_POSTS} POST uploads")
    assert posts == _POSTS, f"PostRequests over the measured window was {posts}, expected {_POSTS}"
    total = _sum(cw, bucket, "AllRequests", start)
    assert total == 1 + _POSTS + 1, (
        f"AllRequests over the measured window was {total}, expected 1 PUT + {_POSTS} POST + 1 LIST"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
