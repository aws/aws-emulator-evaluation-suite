"""managed-security-headers-policy-sends-hsts-max-age-without-include-subdomains."""
from __future__ import annotations

import json
import time

import requests

from behavioral_harness import tags

CHECK = "managed-security-headers-policy-sends-hsts-max-age-without-include-subdomains"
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


#: Managed-SecurityHeadersPolicy, an AWS managed response headers policy.
MANAGED_SECURITY_HEADERS = "67f7725c-6f97-4210-82d7-5512b31e9d03"


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A cache behavior with the managed SecurityHeadersPolicy adds its security headers to every
    response; Strict-Transport-Security is exactly `max-age=31536000`, with no includeSubDomains or
    preload.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/using-managed-response-headers-policies.html
    """
    cf = ctx.client("cloudfront")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-behav-cfhsts-").lower()
    _create_bucket(ctx, s3, bucket)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx.client("s3"), bucket))
    body = b"sim2real-managed-security-headers-origin"
    s3.put_object(Bucket=bucket, Key="page.txt", Body=body, ContentType="text/plain")

    oac_id = _create_oac(ctx, cf)
    domain = _create_distribution(
        ctx, cf, s3, bucket, oac_id, "sim2real managed security headers policy",
        {"ResponseHeadersPolicyId": MANAGED_SECURITY_HEADERS},
    )
    edge, route = ctx.endpoint_route(domain)
    answer = _get_until(ctx, f"{edge}/page.txt", route,
                        lambda r: r.status_code == 200 and "strict-transport-security" in r.headers,
                        "the object with the managed policy's headers")
    assert answer.content == body, f"the edge served {answer.content[:200]!r}"
    got = {k: answer.headers.get(k) for k in (
        "strict-transport-security", "x-content-type-options", "x-frame-options", "referrer-policy",
        "x-xss-protection")}
    assert got == {
        "strict-transport-security": "max-age=31536000",
        "x-content-type-options": "nosniff",
        "x-frame-options": "SAMEORIGIN",
        "referrer-policy": "strict-origin-when-cross-origin",
        "x-xss-protection": "1; mode=block",
    }, f"the managed SecurityHeadersPolicy's headers at the edge: {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
