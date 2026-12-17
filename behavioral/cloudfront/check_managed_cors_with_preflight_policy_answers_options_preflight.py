"""managed-cors-with-preflight-policy-answers-options-preflight."""
from __future__ import annotations

import json
import re
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "managed-cors-with-preflight-policy-answers-options-preflight"
GROUP = "cors"
SERVICES = ["cloudfront"]

#: Ceiling for a distribution to reach Deployed, in create and in teardown; a bound, not a claim.
DEPLOY_DEADLINE_S = 900
POLICY_NAME = "Managed-CORS-With-Preflight"
NO_CACHE_POLICY_NAME = "Managed-CachingDisabled"
VIEWER_ORIGIN = "https://example.org"
REQUESTED_HEADER = "x-requested-with"
OBJECT_KEY = "pages/settings.json"
OBJECT_BODY = b'{"theme": "dark"}'


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """With the managed CORS-With-Preflight policy over a private S3 object, a GET preflight gets a
    non-2xx status with the policy's Allow-Origin and Allow-Methods, one naming a disallowed header
    the same status and no CORS header, and the actual GET only the simple-request CORS headers.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/using-managed-response-headers-policies.html
    """
    cf = ctx.client("cloudfront")
    s3 = ctx.client("s3")

    policy_id = _managed_id(cf, "list_response_headers_policies", "ResponseHeadersPolicyList",
                            "ResponseHeadersPolicy", "ResponseHeadersPolicyConfig", POLICY_NAME)
    cors = cf.get_response_headers_policy(Id=policy_id)["ResponseHeadersPolicy"][
        "ResponseHeadersPolicyConfig"]["CorsConfig"]
    origins = cors["AccessControlAllowOrigins"]["Items"]
    methods = {m.lower() for m in cors["AccessControlAllowMethods"]["Items"]}
    allow_headers = {h.lower() for h in cors["AccessControlAllowHeaders"]["Items"]}
    assert origins == ["*"], f"{POLICY_NAME} AccessControlAllowOrigins is {origins!r}"
    simple = _simple_request_headers(cors)
    assert {"get", "options"} <= methods, f"{POLICY_NAME} AccessControlAllowMethods is {methods!r}"
    no_cache_id = _managed_id(cf, "list_cache_policies", "CachePolicyList", "CachePolicy",
                              "CachePolicyConfig", NO_CACHE_POLICY_NAME)

    bucket = _origin_bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key=OBJECT_KEY, Body=OBJECT_BODY, ContentType="application/json")
    oac_id = _origin_access_control(ctx, cf)
    dist = _distribution(ctx, cf, bucket, oac_id, no_cache_id, policy_id)
    _grant_distribution_read(ctx, s3, bucket, dist["ARN"])
    _poll_deployed(cf, dist["Id"], _budget(ctx, DEPLOY_DEADLINE_S))

    url, route = ctx.endpoint_route(f"{dist['DomainName']}/{OBJECT_KEY}")
    actual = _poll_served(ctx, url, {**route, "Origin": VIEWER_ORIGIN})
    assert actual.content == OBJECT_BODY, f"cross-origin GET body {actual.content[:200]!r}"
    assert _cors_headers(actual) == simple, (
        f"the actual GET must carry {simple!r} alone, got {_cors_headers(actual)!r}"
    )

    preflight = _preflight(ctx, url, route, None)
    got = _cors_headers(preflight)
    assert not 200 <= preflight.status_code < 300, (
        f"the preflight is not answered 2xx in front of this origin; got "
        f"{preflight.status_code!r} {preflight.text[:200]!r}"
    )
    assert got.get("access-control-allow-origin") == "*", f"preflight Allow-Origin: {got!r}"
    assert _listed(got.get("access-control-allow-methods")) == methods, (
        f"preflight Allow-Methods {got!r}, the policy defines {sorted(methods)!r}"
    )
    assert "access-control-allow-headers" not in got and not allow_headers, (
        f"the policy allows headers {sorted(allow_headers)!r}; the preflight answered {got!r}"
    )

    # A header the policy's AccessControlAllowHeaders does not cover fails the CORS match.
    assert not allow_headers & {"*", REQUESTED_HEADER}, (
        f"{POLICY_NAME} now allows {sorted(allow_headers)!r}; the header must fall outside it"
    )
    asked = _preflight(ctx, url, route, REQUESTED_HEADER)
    assert (asked.status_code, _cors_headers(asked)) == (preflight.status_code, {}), (
        f"a preflight requesting a header the policy does not allow gets the plain preflight's "
        f"status {preflight.status_code!r} and no CORS header; got "
        f"{(asked.status_code, _cors_headers(asked))!r}"
    )


def _preflight(ctx, url: str, route: dict, request_headers):
    """One CORS preflight OPTIONS asking to GET, optionally naming a request header."""
    headers = {**route, "Origin": VIEWER_ORIGIN, "Access-Control-Request-Method": "GET"}
    if request_headers:
        headers["Access-Control-Request-Headers"] = request_headers
    return requests.options(url, headers=headers, timeout=20, verify=ctx.http_verify)


def _listed(value) -> set:
    """A comma-separated header value as a set of its trimmed, lower-cased items."""
    return {item.strip().lower() for item in (value or "").split(",") if item.strip()}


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
    bucket = ctx.unique_name("sim2real-cors-preflight-").lower()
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
        "Name": ctx.unique_name("sim2real-cors-preflight-"),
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
            "CallerReference": ctx.unique_name("sim2real-cors-preflight-"),
            "Comment": "cors preflight through the edge",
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
                "AllowedMethods": {
                    "Quantity": 3, "Items": ["GET", "HEAD", "OPTIONS"],
                    "CachedMethods": {"Quantity": 2, "Items": ["GET", "HEAD"]},
                },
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
