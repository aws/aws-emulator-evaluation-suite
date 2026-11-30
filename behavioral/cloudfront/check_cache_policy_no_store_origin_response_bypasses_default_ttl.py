"""cache-policy-no-store-origin-response-bypasses-default-ttl."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cache-policy-no-store-origin-response-bypasses-default-ttl"
GROUP = "caching"
SERVICES = ["cloudfront"]

#: Marks a failure caused by an edge data plane that serves no traffic at all.
DATAPLANE_MARKER = "DATAPLANE_UNIMPLEMENTED"

#: Large enough that the control object, cached under DefaultTTL, could never expire during the run.
_DEFAULT_TTL_S = 86400


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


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
    holder = {"etag": ""}

    def probe() -> str:
        r = cf.get_distribution(Id=dist_id)
        holder["etag"] = r["ETag"]
        return r["Distribution"]["Status"]

    _poll_until(probe, lambda s: s == "Deployed", timeout_s=timeout_s, interval_s=interval_s,
                description=f"distribution {dist_id} to reach Deployed")
    return holder["etag"]


def _disable_and_delete_distribution(cf, dist_id) -> None:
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
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})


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


def _fetch_ok(session, url, *, timeout_s=180.0, interval_s=5.0):
    """GET url until it answers 200, then return that response; raise (marked) on exhaustion."""
    last = None

    def probe():
        nonlocal last
        try:
            last = session.get(url, timeout=15)
        except requests.RequestException as exc:  # transport only, during edge propagation
            last = exc
            return None
        return last

    try:
        return _poll_until(probe, lambda r: r is not None and r.status_code == 200,
                           timeout_s=timeout_s, interval_s=interval_s,
                           description=f"200 from {url}")
    except AssertionError as exc:
        raise AssertionError(f"{DATAPLANE_MARKER}: {exc}") from exc


@tags("axis:happy-path", "concern:data-plane", "dp:endpoint", "plane:data", "cap:c1")
def run(ctx) -> None:
    """A cache behavior whose policy has DefaultTTL=86400 never caches an object whose origin
    response carries Cache-Control no-store, so a repeat GET keeps reaching the origin and sees
    the object's new body right after it changes; a sibling object with neither header IS cached.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/Expiration.html
    """
    cf = ctx.client("cloudfront")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-behav-cfnostore-").lower()
    _create_bucket(ctx, s3, bucket)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx.client("s3"), bucket))

    no_store_key = "nostore.txt"
    control_key = "control.txt"
    no_store_v1 = b"sim2real-no-store-version-1"
    control_body = b"sim2real-default-ttl-control"
    no_store_v2 = b"sim2real-no-store-version-2"

    s3.put_object(Bucket=bucket, Key=no_store_key, Body=no_store_v1, ContentType="text/plain",
                  CacheControl="no-store")
    # No CacheControl and no Expires at all: this object's freshness is governed by DefaultTTL.
    s3.put_object(Bucket=bucket, Key=control_key, Body=control_body, ContentType="text/plain")

    policy_id = cf.create_cache_policy(CachePolicyConfig={
        "Name": ctx.unique_name("sim2real-behav-cfnostore-"),
        "Comment": "sim2real DefaultTTL with a no-store origin response",
        "MinTTL": 0,
        "DefaultTTL": _DEFAULT_TTL_S,
        "MaxTTL": _DEFAULT_TTL_S,
        "ParametersInCacheKeyAndForwardedToOrigin": {
            "EnableAcceptEncodingGzip": False,
            "EnableAcceptEncodingBrotli": False,
            "HeadersConfig": {"HeaderBehavior": "none"},
            "CookiesConfig": {"CookieBehavior": "none"},
            "QueryStringsConfig": {"QueryStringBehavior": "none"},
        },
    })["CachePolicy"]["Id"]
    ctx.on_cleanup(_teardown(
        lambda: _delete_with_etag(cf.get_cache_policy, cf.delete_cache_policy, policy_id),
        "NoSuchCachePolicy"))

    oac_id = cf.create_origin_access_control(OriginAccessControlConfig={
        "Name": ctx.unique_name("sim2real-behav-cfnostore-oac-"),
        "OriginAccessControlOriginType": "s3",
        "SigningBehavior": "always",
        "SigningProtocol": "sigv4",
    })["OriginAccessControl"]["Id"]
    ctx.on_cleanup(_teardown(
        lambda: _delete_with_etag(cf.get_origin_access_control, cf.delete_origin_access_control,
                                  oac_id),
        "NoSuchOriginAccessControl"))

    dist = cf.create_distribution(DistributionConfig={
        "CallerReference": ctx.unique_name("sim2real-behav-cfnostore-cr-"),
        "Comment": "sim2real no-store origin response bypasses DefaultTTL",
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
            "CachePolicyId": policy_id,
        },
    })["Distribution"]
    dist_id = dist["Id"]
    # Registered before anything else can raise: the id is server-minted.
    ctx.on_cleanup(lambda: _disable_and_delete_distribution(cf, dist_id))
    domain = dist["DomainName"]
    cf.tag_resource(Resource=dist["ARN"],
                    Tags={"Items": [{"Key": "sim2real", "Value": "behavioral"}]})

    _allow_cloudfront_oac(s3, bucket, dist["ARN"])
    _wait_distribution_deployed(cf, dist_id)

    # ONE keep-alive session for every request: keep-alive pins the TCP connection and therefore
    # the edge POP, so a Miss or Hit cannot be explained by a different POP.
    session = requests.Session()
    edge, route = ctx.endpoint_route(domain)
    session.headers.update(route)
    no_store_url = f"{edge}/{no_store_key}"
    control_url = f"{edge}/{control_key}"

    # Positive control first: the object with no origin freshness header at all is cached under
    # DefaultTTL, so an immediate repeat GET must Hit.
    control_cold = _fetch_ok(session, control_url)
    assert control_cold.content == control_body, (
        f"the control object served {control_cold.content[:60]!r} on a cold fetch, not the "
        f"origin object {control_body!r}"
    )
    assert control_cold.headers.get("X-Cache") == "Miss from cloudfront", (
        f"the first request to the control object must be a cold Miss, got "
        f"{control_cold.headers.get('X-Cache')!r}"
    )
    control_warm = session.get(control_url, timeout=15)
    assert control_warm.headers.get("X-Cache") == "Hit from cloudfront", (
        f"the control object, which sends no Cache-Control or Expires, must be cached under "
        f"DefaultTTL={_DEFAULT_TTL_S}s; got {control_warm.headers.get('X-Cache')!r}"
    )

    no_store_cold = _fetch_ok(session, no_store_url)
    assert no_store_cold.content == no_store_v1, (
        f"the no-store object served {no_store_cold.content[:60]!r} on a cold fetch, not the "
        f"origin object {no_store_v1!r}"
    )
    assert no_store_cold.headers.get("X-Cache") == "Miss from cloudfront", (
        f"the first request to the no-store object must be a cold Miss, got "
        f"{no_store_cold.headers.get('X-Cache')!r}"
    )
    no_store_warm = session.get(no_store_url, timeout=15)
    assert no_store_warm.headers.get("X-Cache") == "Miss from cloudfront", (
        f"a no-store origin response must never be cached, even under DefaultTTL="
        f"{_DEFAULT_TTL_S}s; got {no_store_warm.headers.get('X-Cache')!r}"
    )
    assert no_store_warm.content == no_store_v1, (
        f"the repeat no-store fetch served {no_store_warm.content[:60]!r}, not {no_store_v1!r}"
    )

    # Change the origin object, then read it back from S3 itself: from here on, an edge response
    # carrying v1 is positive evidence the origin was not contacted, and v2 is evidence it was.
    s3.put_object(Bucket=bucket, Key=no_store_key, Body=no_store_v2, ContentType="text/plain",
                  CacheControl="no-store")
    origin_now = s3.get_object(Bucket=bucket, Key=no_store_key)["Body"].read()
    assert origin_now == no_store_v2, (
        f"the origin overwrite did not land, so nothing below is attributable to caching: "
        f"{origin_now!r}"
    )

    after_change = session.get(no_store_url, timeout=15)
    assert after_change.status_code == 200, (
        f"the no-store path stopped serving after the origin change: "
        f"{after_change.status_code!r} / {after_change.text[:200]!r}"
    )
    assert after_change.content == no_store_v2, (
        f"a behavior with DefaultTTL={_DEFAULT_TTL_S}s must still see the no-store object's new "
        f"body {no_store_v2!r} right after it changes, because no-store is never cached; got "
        f"{after_change.content[:60]!r}"
    )
    assert after_change.headers.get("X-Cache") == "Miss from cloudfront", (
        f"the no-store object served its new body but reported X-Cache="
        f"{after_change.headers.get('X-Cache')!r} — serving v2 without a Miss means the edge "
        f"answered from something other than a fresh origin fetch"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
