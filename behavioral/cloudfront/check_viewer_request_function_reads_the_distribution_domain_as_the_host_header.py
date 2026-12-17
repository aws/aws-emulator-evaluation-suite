"""viewer-request-function-reads-the-distribution-domain-as-the-host-header."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "viewer-request-function-reads-the-distribution-domain-as-the-host-header"
GROUP = "edge-functions"
SERVICES = ["cloudfront"]

# Managed policies, by their documented public ids.
CACHING_DISABLED = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"
_TAGS = [{"Key": "sim2real", "Value": "true"}]


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _poll(ctx, probe, done, *, cap_s, what):
    """probe() until done(result); reads first, then backs off from 2 s up to 20 s."""
    deadline = time.monotonic() + _budget_s(ctx, cap_s)
    delay, last = 2.0, None
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() >= deadline:
            if _budget_spent(ctx):
                raise TimeoutError(f"{what}: the run budget ended first; not graded")
            raise AssertionError(f"{what} not reached within {cap_s}s; last {last!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 20.0)


def _deployed(ctx, cf, dist_id):
    _poll(ctx, lambda: cf.get_distribution(Id=dist_id)["Distribution"]["Status"],
          lambda s: s == "Deployed", cap_s=1500, what=f"distribution {dist_id} Deployed")


def _delete_distribution(ctx, cf, dist_id):
    """Disable, wait for the disabled config to deploy, delete; a distribution already gone is done."""
    try:
        got = cf.get_distribution_config(Id=dist_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchDistribution":
            return
        raise
    config = got["DistributionConfig"]
    if config["Enabled"]:
        config["Enabled"] = False
        cf.update_distribution(Id=dist_id, IfMatch=got["ETag"], DistributionConfig=config)
    _deployed(ctx, cf, dist_id)
    cf.delete_distribution(Id=dist_id, IfMatch=cf.get_distribution(Id=dist_id)["ETag"])


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` where a failed delete raises, unless the resource is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete(s3, bucket):
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"], "VersionId": o["VersionId"]}
                for o in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if keys:
            failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
            if failed:
                raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:2]!r}")
    s3.delete_bucket(Bucket=bucket)


def _oac_bucket_distribution(ctx, objects, behavior):
    """A private bucket holding ``objects`` behind an OAC distribution; returns its domain name."""
    cf, s3 = ctx.client("cloudfront"), ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-cfs3-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAGS})
    for key, (body, content_type) in objects.items():
        s3.put_object(Bucket=bucket, Key=key, Body=body, ContentType=content_type)
    oac = cf.create_origin_access_control(OriginAccessControlConfig={
        "Name": ctx.unique_name("sim2real-xsvc-oac-")[:64], "OriginAccessControlOriginType": "s3",
        "SigningBehavior": "always", "SigningProtocol": "sigv4",
    })["OriginAccessControl"]["Id"]
    ctx.on_cleanup(_teardown(
        lambda: cf.delete_origin_access_control(Id=oac, IfMatch=cf.get_origin_access_control(Id=oac)["ETag"]),
        "NoSuchOriginAccessControl"))
    dist = cf.create_distribution_with_tags(DistributionConfigWithTags={
        "DistributionConfig": {
            "CallerReference": ctx.unique_name("sim2real-cf-"),
            "Comment": "sim2real s3 origin headers",
            "Enabled": True,
            "Origins": {"Quantity": 1, "Items": [{
                "Id": "s3", "DomainName": f"{bucket}.s3.{ctx.region}.amazonaws.com",
                "S3OriginConfig": {"OriginAccessIdentity": ""}, "OriginAccessControlId": oac,
            }]},
            "DefaultCacheBehavior": {"TargetOriginId": "s3", "ViewerProtocolPolicy": "https-only",
                                     **behavior},
        },
        "Tags": {"Items": _TAGS},
    })["Distribution"]
    dist_id = dist["Id"]
    ctx.on_cleanup(lambda: _delete_distribution(ctx, cf, dist_id))
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "cloudfront.amazonaws.com"},
        "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*",
        "Condition": {"StringEquals": {"AWS:SourceArn": dist["ARN"]}},
    }]}))
    _deployed(ctx, cf, dist_id)
    return dist["DomainName"]


def _edge_get(ctx, domain, path, done, what):
    """GET https://<domain><path> through the edge until done(response); transport errors retry."""
    url, route = ctx.endpoint_route(domain)

    def fetch():
        try:
            return requests.get(f"{url}{path}", headers=route, verify=ctx.http_verify, timeout=20)
        except requests.RequestException as exc:
            return exc

    return _poll(ctx, fetch, lambda r: isinstance(r, requests.Response) and done(r), cap_s=600, what=what)


def _function(ctx, code):
    """A cloudfront-js-2.0 function published to LIVE; returns (name, LIVE ARN)."""
    cf = ctx.client("cloudfront")
    name = ctx.unique_name("sim2real-behav-cffn-")[:64]
    made = cf.create_function(Name=name, FunctionConfig={"Comment": "sim2real", "Runtime": "cloudfront-js-2.0"},
                              FunctionCode=code.encode())
    ctx.on_cleanup(lambda: _delete_function(ctx, cf, name))
    meta = cf.publish_function(Name=name, IfMatch=made["ETag"])["FunctionSummary"]["FunctionMetadata"]
    assert meta["Stage"] == "LIVE", f"PublishFunction left the function in stage {meta['Stage']!r}"
    return name, meta["FunctionARN"]


def _delete_function(ctx, cf, name):
    """DeleteFunction, at most 10 attempts with backoff while the deleted distribution still holds
    it; gone is done, anything else raises."""
    delay = 2.0
    for attempt in range(10):
        try:
            cf.delete_function(Name=name, IfMatch=cf.describe_function(Name=name)["ETag"])
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchFunctionExists":
                return
            if code != "FunctionInUse" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 60.0)


# Answers at the edge with the Host header the function was given, so no origin is involved.
_ECHO_HOST = """
function handler(event) {
    var host = event.request.headers.host;
    return { statusCode: 200, statusDescription: 'OK',
             headers: { 'x-seen-host': { value: host ? host.value : '(none)' } } };
}
"""


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A viewer-request function reads event.request.headers.host as the viewer sent it: the
    distribution's own domain name, which functions copy into forwarding and redirect headers."""
    _, fn_arn = _function(ctx, _ECHO_HOST)
    domain = _oac_bucket_distribution(ctx, {"index.html": (b"origin", "text/html")}, {
        "CachePolicyId": CACHING_DISABLED,
        "FunctionAssociations": {"Quantity": 1, "Items": [{"FunctionARN": fn_arn, "EventType": "viewer-request"}]},
    })
    got = _edge_get(ctx, domain, "/index.html", lambda r: r.status_code == 200 and "x-seen-host" in r.headers,
                    "the function's generated 200")
    assert got.content == b"", f"the generated answer carried a body {got.content[:100]!r}"
    assert got.headers["x-seen-host"] == domain, (
        f"the function read Host {got.headers['x-seen-host']!r}, expected the distribution domain {domain!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
