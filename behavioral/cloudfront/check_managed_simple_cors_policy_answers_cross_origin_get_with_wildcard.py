"""managed-simple-cors-policy-answers-cross-origin-get-with-wildcard."""
from __future__ import annotations

import json
import re
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "managed-simple-cors-policy-answers-cross-origin-get-with-wildcard"
GROUP = "cors"
SERVICES = ["cloudfront"]

#: Ceiling for a distribution to reach Deployed, in create and in teardown; a bound, not a claim.
DEPLOY_DEADLINE_S = 900
POLICY_NAME = "Managed-SimpleCORS"
NO_CACHE_POLICY_NAME = "Managed-CachingDisabled"
VIEWER_ORIGIN = "https://example.org"
OBJECT_KEY = "pages/greeting.txt"
OBJECT_BODY = b"hello from a private origin object\n"


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A distribution whose default cache behavior uses the managed SimpleCORS policy answers a
    viewer GET carrying Origin with the object and the policy's Access-Control-Allow-Origin: *,
    and adds no CORS header to the same GET without Origin.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/using-managed-response-headers-policies.html
    """
    cf = ctx.client("cloudfront")
    s3 = ctx.client("s3")

    policy_id = _managed_id(cf, "list_response_headers_policies", "ResponseHeadersPolicyList",
                            "ResponseHeadersPolicy", "ResponseHeadersPolicyConfig", POLICY_NAME)
    cors = cf.get_response_headers_policy(Id=policy_id)["ResponseHeadersPolicy"][
        "ResponseHeadersPolicyConfig"]["CorsConfig"]
    allowed_origins = cors["AccessControlAllowOrigins"]["Items"]
    assert allowed_origins == ["*"], (
        f"{POLICY_NAME} must allow every origin, its AccessControlAllowOrigins is {allowed_origins!r}"
    )
    simple = _simple_request_headers(cors)
    assert simple["access-control-allow-origin"] == "*", f"{POLICY_NAME} answers {simple!r}"
    no_cache_id = _managed_id(cf, "list_cache_policies", "CachePolicyList", "CachePolicy",
                              "CachePolicyConfig", NO_CACHE_POLICY_NAME)

    bucket = _origin_bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key=OBJECT_KEY, Body=OBJECT_BODY, ContentType="text/plain")
    oac_id = _origin_access_control(ctx, cf)
    dist = _distribution(ctx, cf, bucket, oac_id, no_cache_id, policy_id)
    _grant_distribution_read(ctx, s3, bucket, dist["ARN"])
    _poll_deployed(cf, dist["Id"], _budget(ctx, DEPLOY_DEADLINE_S))

    url, route = ctx.endpoint_route(f"{dist['DomainName']}/{OBJECT_KEY}")
    cross = _poll_served(ctx, url, {**route, "Origin": VIEWER_ORIGIN})
    assert cross.content == OBJECT_BODY, f"cross-origin GET body {cross.content[:200]!r}"
    assert _cors_headers(cross) == simple, (
        f"cross-origin GET must carry {simple!r}, got {_cors_headers(cross)!r}"
    )

    plain = requests.get(url, headers=route, timeout=20, verify=ctx.http_verify)
    assert (plain.status_code, plain.content) == (200, OBJECT_BODY), (
        f"GET without Origin: {(plain.status_code, plain.content[:200])!r}"
    )
    assert _cors_headers(plain) == {}, (
        f"a GET without Origin is no CORS request and gets no CORS header: {_cors_headers(plain)!r}"
    )


def _simple_request_headers(cors: dict) -> dict:
    """The CORS headers a policy defines for an actual (non-preflight) cross-origin request."""
    want = {"access-control-allow-origin": ", ".join(cors["AccessControlAllowOrigins"]["Items"])}
    exposed = (cors.get("AccessControlExposeHeaders") or {}).get("Items") or []
    if exposed:
        want["access-control-expose-headers"] = ", ".join(exposed)
    if cors["AccessControlAllowCredentials"]:
        want["access-control-allow-credentials"] = "true"
    return want


def _cors_headers(resp) -> dict:
    return {k.lower(): v for k, v in resp.headers.items() if k.lower().startswith("access-control-")}


def _managed_id(cf, op: str, list_key: str, item_key: str, config_key: str, name: str) -> str:
    """The id of the AWS-managed policy named ``name``, found by paging the managed list."""
    marker = None
    while True:
        kwargs = {"Type": "managed", **({"Marker": marker} if marker else {})}
        page = getattr(cf, op)(**kwargs)[list_key]
        for item in page.get("Items") or []:
            if item[item_key][config_key]["Name"] == name:
                return item[item_key]["Id"]
        marker = page.get("NextMarker")
        if not marker:
            raise AssertionError(f"managed policy {name!r} is not listed by {op}")


def _origin_bucket(ctx, s3) -> str:
    """A private bucket, all public access blocked, emptied and deleted at cleanup."""
    bucket = ctx.unique_name("sim2real-cors-simple-").lower()
    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _drop_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents") or []]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _origin_access_control(ctx, cf) -> str:
    oac_id = cf.create_origin_access_control(OriginAccessControlConfig={
        "Name": ctx.unique_name("sim2real-cors-simple-"),
        "OriginAccessControlOriginType": "s3",
        "SigningBehavior": "always",
        "SigningProtocol": "sigv4",
    })["OriginAccessControl"]["Id"]
    assert re.fullmatch(r"E[A-Z0-9]{8,}", oac_id), f"origin access control id shape: {oac_id!r}"

    def drop() -> None:
        try:
            etag = cf.get_origin_access_control(Id=oac_id)["ETag"]
            cf.delete_origin_access_control(Id=oac_id, IfMatch=etag)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchOriginAccessControl":
                raise

    ctx.on_cleanup(drop)
    return oac_id


def _distribution(ctx, cf, bucket: str, oac_id: str, cache_policy_id: str, rhp_id: str) -> dict:
    """One distribution in front of the bucket, retired (disabled, then deleted) at cleanup."""
    dist = cf.create_distribution_with_tags(DistributionConfigWithTags={
        "DistributionConfig": {
            "CallerReference": ctx.unique_name("sim2real-cors-simple-"),
            "Comment": "simple cors viewer get",
            "Enabled": True,
            "Origins": {"Quantity": 1, "Items": [{
                "Id": "private-bucket",
                "DomainName": f"{bucket}.s3.{ctx.region}.amazonaws.com",
                "OriginAccessControlId": oac_id,
                "S3OriginConfig": {"OriginAccessIdentity": ""},
            }]},
            "DefaultCacheBehavior": {
                "TargetOriginId": "private-bucket",
                "ViewerProtocolPolicy": "https-only",
                "CachePolicyId": cache_policy_id,
                "ResponseHeadersPolicyId": rhp_id,
            },
        },
        "Tags": {"Items": [{"Key": "sim2real", "Value": CHECK}]},
    })["Distribution"]
    ctx.on_cleanup(lambda dist_id=dist["Id"]: _retire(ctx, cf, dist_id))
    assert re.fullmatch(r"E[A-Z0-9]{8,}", dist["Id"]), f"distribution id shape: {dist['Id']!r}"
    assert re.fullmatch(rf"arn:aws[a-z-]*:cloudfront::{ctx.account}:distribution/{dist['Id']}",
                        dist["ARN"]), f"distribution ARN shape: {dist['ARN']!r}"
    return dist


def _grant_distribution_read(ctx, s3, bucket: str, dist_arn: str) -> None:
    """Let only this distribution read the bucket's objects, through its origin access control."""
    partition = dist_arn.split(":")[1]
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "cloudfront.amazonaws.com"},
            "Action": "s3:GetObject",
            "Resource": f"arn:{partition}:s3:::{bucket}/*",
            "Condition": {"StringEquals": {"AWS:SourceArn": dist_arn}},
        }],
    }))


def _budget(ctx, want_s: float) -> float:
    """``want_s`` capped by the check's time left, never below a floor."""
    left = ctx.time_left()
    return want_s if left is None else max(30.0, min(want_s, left - 20.0))


def _poll_deployed(cf, dist_id: str, budget_s: float) -> str:
    """Read GetDistribution until Status is Deployed; return that read's ETag."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        got = cf.get_distribution(Id=dist_id)
        status = got["Distribution"]["Status"]
        if status == "Deployed":
            return got["ETag"]
        if time.monotonic() > deadline:
            raise AssertionError(f"distribution still {status!r} at its deploy deadline")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _poll_served(ctx, url: str, headers: dict, *, ceiling_s: float = 300.0):
    """GET ``url`` until the edge answers 200, while the new domain propagates; fail naming the last."""
    deadline = time.monotonic() + _budget(ctx, ceiling_s)
    pause = 2.0
    while True:
        try:
            last = requests.get(url, headers=headers, timeout=20, verify=ctx.http_verify)
            if last.status_code == 200:
                return last
            seen = (last.status_code, last.text[:200])
        except requests.RequestException as exc:
            seen = repr(exc)
        if time.monotonic() > deadline:
            raise AssertionError(f"GET through the distribution never answered 200; last {seen!r}")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _retire(ctx, cf, dist_id: str) -> None:
    """Disable the distribution, wait for it to deploy, delete it and read it gone."""
    try:
        got = cf.get_distribution_config(Id=dist_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchDistribution":
            return
        raise
    config, etag = got["DistributionConfig"], got["ETag"]
    if config["Enabled"]:
        config["Enabled"] = False
        cf.update_distribution(Id=dist_id, IfMatch=etag, DistributionConfig=config)
    etag = _poll_deployed(cf, dist_id, _budget(ctx, DEPLOY_DEADLINE_S))
    cf.delete_distribution(Id=dist_id, IfMatch=etag)
    try:
        cf.get_distribution(Id=dist_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchDistribution":
            return
        raise
    raise AssertionError("the distribution still reads after DeleteDistribution")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
