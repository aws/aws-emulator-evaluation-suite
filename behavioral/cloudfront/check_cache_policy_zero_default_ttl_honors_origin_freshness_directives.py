"""cache-policy-zero-default-ttl-honors-origin-freshness-directives."""
from __future__ import annotations

import email.utils
import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cache-policy-zero-default-ttl-honors-origin-freshness-directives"
GROUP = "caching"
SERVICES = ["cloudfront"]

#: Marks a failure caused by an edge data plane that serves no traffic at all.
DATAPLANE_MARKER = "DATAPLANE_UNIMPLEMENTED"

#: Long enough that a cold GET followed immediately by a warm GET cannot age out of it.
_FRESHNESS_S = 300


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
    """A cache behavior whose policy has DefaultTTL=0 still caches an object whose origin response
    carries Cache-Control max-age, s-maxage or Expires: each is honored on its own, so the
    repeat GET is a cache Hit even though DefaultTTL applies only when neither header is sent.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/Expiration.html
    """
    cf = ctx.client("cloudfront")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-behav-cffresh-").lower()
    _create_bucket(ctx, s3, bucket)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx.client("s3"), bucket))

    body = b"sim2real-origin-freshness-object"
    max_age_key = "maxage.txt"
    s_maxage_key = "smaxage.txt"
    expires_key = "expires.txt"

    s3.put_object(Bucket=bucket, Key=max_age_key, Body=body, ContentType="text/plain",
                  CacheControl=f"max-age={_FRESHNESS_S}")
    s3.put_object(Bucket=bucket, Key=s_maxage_key, Body=body, ContentType="text/plain",
                  CacheControl=f"s-maxage={_FRESHNESS_S}")
    expires_value = email.utils.formatdate(time.time() + 3600, usegmt=True)
    s3.put_object(Bucket=bucket, Key=expires_key, Body=body, ContentType="text/plain",
                  Expires=expires_value)

    policy_id = cf.create_cache_policy(CachePolicyConfig={
        "Name": ctx.unique_name("sim2real-behav-cffresh-"),
        "Comment": "sim2real zero DefaultTTL, origin freshness directives",
        "MinTTL": 0,
        "DefaultTTL": 0,
        "MaxTTL": 3600,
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
        "Name": ctx.unique_name("sim2real-behav-cffresh-oac-"),
        "OriginAccessControlOriginType": "s3",
        "SigningBehavior": "always",
        "SigningProtocol": "sigv4",
    })["OriginAccessControl"]["Id"]
    ctx.on_cleanup(_teardown(
        lambda: _delete_with_etag(cf.get_origin_access_control, cf.delete_origin_access_control,
                                  oac_id),
        "NoSuchOriginAccessControl"))

    dist = cf.create_distribution(DistributionConfig={
        "CallerReference": ctx.unique_name("sim2real-behav-cffresh-cr-"),
        "Comment": "sim2real zero DefaultTTL honors origin freshness directives",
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

    for label, key in (
        ("max-age", max_age_key),
        ("s-maxage", s_maxage_key),
        ("Expires", expires_key),
    ):
        url = f"{edge}/{key}"
        cold = _fetch_ok(session, url)
        assert cold.content == body, (
            f"{label} object served {cold.content[:60]!r} on a cold fetch, not the origin "
            f"object {body!r}"
        )
        assert cold.headers.get("X-Cache") == "Miss from cloudfront", (
            f"the first request to the {label} object must be a cold Miss, got "
            f"{cold.headers.get('X-Cache')!r}"
        )
        warm = session.get(url, timeout=15)
        assert warm.headers.get("X-Cache") == "Hit from cloudfront", (
            f"a behavior with DefaultTTL=0 must still cache the {label} object because its "
            f"origin response carries its own freshness directive; got "
            f"{warm.headers.get('X-Cache')!r}"
        )
        assert warm.content == body, (
            f"the warm {label} response served {warm.content[:60]!r}, not {body!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
