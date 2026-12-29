"""custom-error-page-replaces-the-origin-403-for-a-uri-a-viewer-request-function-rewrote."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-error-page-replaces-the-origin-403-for-a-uri-a-viewer-request-function-rewrote"
GROUP = "data-plane"
SERVICES = ["cloudfront"]

#: Managed CachingDisabled: every request reaches the origin, so no leg is served from cache.
MANAGED_CACHING_DISABLED = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"

_TAG_SET = [{"Key": "sim2real", "Value": "behavioral"}]


def _poll_until(probe, predicate, *, timeout_s, interval_s=5.0, description="condition"):
    """Bounded retry that RAISES on timeout — never returns its last value."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"timed out waiting for {description} after {timeout_s}s (last: {last!r})")


def _wait_distribution_deployed(cf, dist_id, *, timeout_s=900.0, interval_s=10.0) -> str:
    """Poll GetDistribution until Status == 'Deployed'; return the ETag read at that moment."""
    holder = {"etag": ""}

    def probe() -> str:
        r = cf.get_distribution(Id=dist_id)
        holder["etag"] = r["ETag"]
        return r["Distribution"]["Status"]

    _poll_until(probe, lambda s: s == "Deployed", timeout_s=timeout_s, interval_s=interval_s,
                description=f"distribution {dist_id} to reach Deployed")
    return holder["etag"]


def _disable_and_delete_distribution(cf, dist_id) -> None:
    """Disable, wait for that change to deploy, then delete."""
    cfg_resp = cf.get_distribution_config(Id=dist_id)
    cfg = cfg_resp["DistributionConfig"]
    etag = cfg_resp["ETag"]
    if cfg.get("Enabled"):
        cfg["Enabled"] = False
        etag = cf.update_distribution(Id=dist_id, IfMatch=etag, DistributionConfig=cfg)["ETag"]
    etag = _wait_distribution_deployed(cf, dist_id)
    cf.delete_distribution(Id=dist_id, IfMatch=etag)


def _delete_with_etag(get_fn, delete_fn, resource_id) -> None:
    delete_fn(Id=resource_id, IfMatch=get_fn(Id=resource_id)["ETag"])


def _create_bucket(ctx, s3, bucket) -> None:
    # us-east-1 is the one region whose create_bucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAG_SET})


def _empty_and_delete_bucket(s3, bucket) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
            if failed:
                raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    s3.delete_bucket(Bucket=bucket)


def _allow_cloudfront_oac(s3, bucket, dist_arn) -> None:
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "AllowCloudFrontServicePrincipal",
            "Effect": "Allow",
            "Principal": {"Service": "cloudfront.amazonaws.com"},
            "Action": "s3:GetObject",
            "Resource": f"arn:aws:s3:::{bucket}/*",
            "Condition": {"StringEquals": {"AWS:SourceArn": dist_arn}},
        }],
    }))


def _create_oac(ctx, cf) -> str:
    oac_id = cf.create_origin_access_control(OriginAccessControlConfig={
        "Name": ctx.unique_name("sim2real-behav-cf-oac-"),
        "OriginAccessControlOriginType": "s3",
        "SigningBehavior": "always",
        "SigningProtocol": "sigv4",
    })["OriginAccessControl"]["Id"]
    ctx.on_cleanup(lambda: _delete_with_etag(cf.get_origin_access_control,
                                             cf.delete_origin_access_control, oac_id))
    return oac_id


def _create_distribution(ctx, cf, s3, bucket, oac_id, comment, behavior_extra, **config_extra):
    """An enabled distribution over the bucket through OAC, Deployed; returns its domain."""
    dist = cf.create_distribution(DistributionConfig={
        "CallerReference": ctx.unique_name("sim2real-behav-cf-cr-"),
        "Comment": comment,
        "Enabled": True,
        "Origins": {"Quantity": 1, "Items": [{
            "Id": "s3origin",
            "DomainName": f"{bucket}.s3.{ctx.region}.amazonaws.com",
            "S3OriginConfig": {"OriginAccessIdentity": ""},
            "OriginAccessControlId": oac_id,
        }]},
        "DefaultCacheBehavior": {
            "TargetOriginId": "s3origin",
            "ViewerProtocolPolicy": "allow-all",
            "CachePolicyId": MANAGED_CACHING_DISABLED,
            **behavior_extra,
        },
        **config_extra,
    })["Distribution"]
    dist_id = dist["Id"]
    # Registered before anything else can raise: the id is server-minted.
    ctx.on_cleanup(lambda: _disable_and_delete_distribution(cf, dist_id))
    cf.tag_resource(Resource=dist["ARN"], Tags={"Items": _TAG_SET})
    _allow_cloudfront_oac(s3, bucket, dist["ARN"])
    _wait_distribution_deployed(cf, dist_id)
    return dist["DomainName"]


def _get_until(ctx, url, route, done, what, *, timeout_s=180.0):
    """GET until ``done(response)``; the first requests after Deployed may still miss the edge."""
    session = requests.Session()
    session.headers.update(route)
    last = None

    def probe():
        nonlocal last
        try:
            last = session.get(url, timeout=15, allow_redirects=False, verify=ctx.http_verify)
        except requests.RequestException as exc:  # transport only, during edge propagation
            last = exc
            return None
        return last

    return _poll_until(probe, lambda r: r is not None and done(r), timeout_s=timeout_s,
                       description=what)


_REWRITE = (
    "function handler(event) {\n"
    "    var request = event.request;\n"
    "    var last = request.uri.split('/').pop();\n"
    "    if (request.uri.endsWith('/')) { request.uri += 'index.html'; }\n"
    "    else if (last.indexOf('.') === -1) { request.uri += '/index.html'; }\n"
    "    return request;\n"
    "}\n"
)


def _delete_function(cf, name: str) -> None:
    try:
        cf.delete_function(Name=name, IfMatch=cf.describe_function(Name=name)["ETag"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchFunctionExists":
            raise


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A viewer-request function maps extensionless paths to `<path>/index.html`; when the
    rewritten key is missing, the origin's 403 is replaced by the custom error page and status,
    exactly as for a path the function leaves alone.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/GeneratingCustomErrorResponses.html
    """
    cf = ctx.client("cloudfront")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-cferrfn-").lower()
    _create_bucket(ctx, s3, bucket)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx.client("s3"), bucket))
    page = b"<html><body>sim2real custom not found page</body></html>"
    docs = b"<html><body>sim2real docs index</body></html>"
    s3.put_object(Bucket=bucket, Key="errors/404.html", Body=page, ContentType="text/html")
    s3.put_object(Bucket=bucket, Key="docs/index.html", Body=docs, ContentType="text/html")

    name = ctx.unique_name("sim2real-behav-cf-fn-")
    created = cf.create_function(Name=name, FunctionConfig={"Comment": CHECK, "Runtime": "cloudfront-js-2.0"},
                                 FunctionCode=_REWRITE.encode())
    ctx.on_cleanup(lambda: _delete_function(cf, name))
    published = cf.publish_function(Name=name, IfMatch=created["ETag"])
    function_arn = published["FunctionSummary"]["FunctionMetadata"]["FunctionARN"]

    oac_id = _create_oac(ctx, cf)
    domain = _create_distribution(
        ctx, cf, s3, bucket, oac_id, "sim2real custom error page after a URI rewrite",
        {"FunctionAssociations": {"Quantity": 1, "Items": [
            {"EventType": "viewer-request", "FunctionARN": function_arn}]}},
        CustomErrorResponses={"Quantity": 1, "Items": [{
            "ErrorCode": 403, "ResponsePagePath": "/errors/404.html", "ResponseCode": "404",
            "ErrorCachingMinTTL": 0}]},
    )
    edge, route = ctx.endpoint_route(domain)

    served = _get_until(ctx, f"{edge}/docs", route, lambda r: r.status_code == 200,
                        "the rewritten /docs to serve docs/index.html")
    assert served.content == docs, (
        f"/docs must be rewritten to /docs/index.html and serve it, got {served.content[:200]!r}"
    )
    plain = _get_until(ctx, f"{edge}/missing.txt", route, lambda r: r.status_code == 404,
                       "a missing key the function leaves alone")
    assert (plain.status_code, plain.content) == (404, page), (
        f"a missing key the function does not rewrite must get the custom page with 404, got "
        f"{plain.status_code} {plain.content[:200]!r}"
    )
    rewritten = _get_until(ctx, f"{edge}/missing", route, lambda r: r.status_code == 404,
                           "a missing key the function rewrote")
    assert (rewritten.status_code, rewritten.content) == (404, page), (
        f"/missing is rewritten to /missing/index.html, which the bucket lacks: the origin's 403 must "
        f"be replaced by the custom page with 404, got {rewritten.status_code} {rewritten.content[:200]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
