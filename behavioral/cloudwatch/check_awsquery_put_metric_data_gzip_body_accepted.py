"""awsquery-put-metric-data-gzip-body-accepted."""
from __future__ import annotations

import gzip
import time
import urllib.parse
from datetime import datetime, timedelta, timezone

import botocore.serialize
import urllib3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest

from behavioral_harness import tags

CHECK = "awsquery-put-metric-data-gzip-body-accepted"
GROUP = "multi-protocol-wire-parity"
SERVICES = ['cloudwatch']

_POLL_DEADLINE_S = 240.0  # a ceiling for a poll to FAIL at; never asserted as a latency


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:metrics", "dp:api", "plane:data")
def run(ctx) -> None:
    """A gzip-encoded awsQuery PutMetricData body is accepted and its datapoints are readable like a plain one.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_PutMetricData.html
    """
    cw = ctx.client("cloudwatch")
    ns = ctx.unique_name("sim2real-gzipq-") + "/Agent"
    start = datetime.now(timezone.utc).replace(second=0, microsecond=0) - timedelta(minutes=3)
    hosts = [f"host-{i:03d}" for i in range(40)]

    def payload(metric):
        return {"Namespace": ns, "MetricData": [
            {"MetricName": metric, "Dimensions": [{"Name": "Host", "Value": h}], "Value": 1.0,
             "Unit": "Count", "Timestamp": start} for h in hosts]}

    status, body = _query_put(cw, ctx.http_verify, payload("Plain"), gzip_body=False)
    assert status == 200, f"the uncompressed awsQuery PutMetricData returned HTTP {status}: {body[:300]!r}"
    status, body = _query_put(cw, ctx.http_verify, payload("Compressed"), gzip_body=True)
    assert status == 200, f"the gzip-encoded awsQuery PutMetricData returned HTTP {status}: {body[:300]!r}"

    def total(metric):
        q = [{"Id": "s", "Expression": f"SUM(SEARCH('{{{ns},Host}} MetricName=\"{metric}\"', 'Sum', 60))"}]
        res = cw.get_metric_data(MetricDataQueries=q, StartTime=start - timedelta(minutes=2),
                                 EndTime=start + timedelta(minutes=2))["MetricDataResults"]
        return res[0]["Values"]

    got = _poll(lambda: (total("Plain"), total("Compressed")),
                lambda v: v[0] == [40.0] and v[1] == [40.0],
                description="all 40 plain and 40 compressed datapoints summed")
    assert got == ([40.0], [40.0]), f"plain and compressed publishes must read back alike, got {got!r}"


def _query_put(cw, verify, params, *, gzip_body):
    """POST PutMetricData over the awsQuery wire protocol, optionally gzip-encoded; return status, body."""
    op = cw.meta.service_model.operation_model("PutMetricData")
    serialized = botocore.serialize.create_serializer("query").serialize_to_request(params, op)
    url = cw.meta.endpoint_url.rstrip("/") + serialized["url_path"]
    body = urllib.parse.urlencode(serialized["body"]).encode("utf-8")
    headers = dict(serialized["headers"])
    if gzip_body:
        body = gzip.compress(body)
        headers["Content-Encoding"] = "gzip"
    raw_creds = cw._request_signer._credentials
    creds = raw_creds.get_frozen_credentials() if hasattr(raw_creds, "get_frozen_credentials") else raw_creds
    req = AWSRequest(method="POST", url=url, data=body, headers=headers)
    SigV4Auth(creds, cw.meta.service_model.signing_name, cw.meta.region_name).add_auth(req)
    pool = urllib3.PoolManager(
        cert_reqs="CERT_NONE" if verify is False else "CERT_REQUIRED",
        **({"ca_certs": verify} if isinstance(verify, str) else {}),
    )
    resp = pool.request("POST", url, body=body, headers=dict(req.headers.items()), retries=False)
    return resp.status, resp.data.decode("utf-8", "replace")


def _poll(probe, predicate, *, timeout_s=_POLL_DEADLINE_S, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result); FAIL (never skip) naming the last observation."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
