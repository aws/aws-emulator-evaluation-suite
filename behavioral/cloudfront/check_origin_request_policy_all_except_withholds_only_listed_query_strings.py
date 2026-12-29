"""origin-request-policy-all-except-withholds-only-listed-query-strings."""
from __future__ import annotations

import json
import re
import time
import urllib.parse

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "origin-request-policy-all-except-withholds-only-listed-query-strings"
GROUP = "origin-requests"
SERVICES = ["cloudfront"]

_TAG = {"Key": "sim2real", "Value": "origin-request-policy-all-except"}
_WITHHELD = "response-content-disposition"
_DEPLOY_WAIT_S = 1200.0
_SERVE_WAIT_S = 240.0
_UUID_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_EDGE_ID = re.compile(r"E[A-Z0-9]{8,20}")
_EDGE_LABEL = re.compile(r"d[a-z0-9]+")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bounded(ctx, wanted: float, margin: float = 30.0) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - margin))


def _deployed_etag(ctx, cf, dist_id: str) -> str:
    """Poll GetDistribution until the distribution reports Deployed; return that read's ETag."""
    deadline = time.monotonic() + _bounded(ctx, _DEPLOY_WAIT_S)
    status = None
    while True:
        got = cf.get_distribution(Id=dist_id)
        status = got["Distribution"]["Status"]
        if status == "Deployed":
            return got["ETag"]
        if time.monotonic() > deadline:
            raise AssertionError(f"distribution still {status!r} when its deploy wait ran out")
        time.sleep(2)


def _retire_distribution(ctx, cf, dist_id: str) -> None:
    """Disable the distribution, wait for that change to deploy, then delete it."""
    got = cf.get_distribution_config(Id=dist_id)
    config, etag = got["DistributionConfig"], got["ETag"]
    if config["Enabled"]:
        config["Enabled"] = False
        cf.update_distribution(Id=dist_id, IfMatch=etag, DistributionConfig=config)
    cf.delete_distribution(Id=dist_id, IfMatch=_deployed_etag(ctx, cf, dist_id))


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
            if errors:
                raise RuntimeError(f"DeleteObjects kept {len(errors)} object(s): {errors[:2]!r}")
    s3.delete_bucket(Bucket=bucket)


def _origin_request_policy(cf, name: str, query_config: dict) -> str:
    return cf.create_origin_request_policy(OriginRequestPolicyConfig={
        "Name": name,
        "Comment": "sim2real origin request query strings",
        "HeadersConfig": {"HeaderBehavior": "none"},
        "CookiesConfig": {"CookieBehavior": "none"},
        "QueryStringsConfig": query_config,
    })["OriginRequestPolicy"]["Id"]


def _get_when_served(ctx, session, url: str):
    """GET ``url`` until the edge answers 200; a new distribution may refuse or reset at first."""
    deadline = time.monotonic() + _bounded(ctx, _SERVE_WAIT_S)
    last = None
    while True:
        try:
            resp = session.get(url, timeout=20, verify=ctx.http_verify)
            last = resp.status_code
            if resp.status_code == 200:
                return resp
        except (requests.ConnectionError, requests.Timeout) as exc:
            last = type(exc).__name__
        if time.monotonic() > deadline:
            raise AssertionError(f"{url} never answered 200 through the distribution; last {last!r}")
        time.sleep(2)


@tags("axis:negative-delivery", "cap:c1", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An origin request policy with QueryStringBehavior allExcept withholds exactly the listed
    query string from the origin and still forwards every other one; a twin cache behavior whose
    policy forwards all query strings delivers the listed one too.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/origin-request-understand-origin-request-policy.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html
    """
    cf = ctx.client("cloudfront")
    s3 = ctx.client("s3")
    token = ctx.unique_name("qs").lower()

    bucket = ctx.unique_name("sim2real-cf-orp-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})
    body = f"origin object {token}\n".encode()
    for prefix in ("every", "trimmed"):
        s3.put_object(Bucket=bucket, Key=f"{prefix}/item.txt", Body=body,
                      ContentType="text/plain")

    # Zero TTLs: every viewer request becomes an origin request, so each answer is the origin's.
    cache_id = cf.create_cache_policy(CachePolicyConfig={
        "Name": ctx.unique_name("sim2real-cf-orp-cp-"),
        "Comment": "sim2real no caching",
        "MinTTL": 0, "DefaultTTL": 0, "MaxTTL": 0,
        "ParametersInCacheKeyAndForwardedToOrigin": {
            "EnableAcceptEncodingGzip": False,
            "EnableAcceptEncodingBrotli": False,
            "HeadersConfig": {"HeaderBehavior": "none"},
            "CookiesConfig": {"CookieBehavior": "none"},
            "QueryStringsConfig": {"QueryStringBehavior": "none"},
        },
    })["CachePolicy"]["Id"]
    assert _UUID_ID.fullmatch(cache_id), f"cache policy Id is not a UUID: {cache_id!r}"
    ctx.on_cleanup(_teardown(
        lambda: cf.delete_cache_policy(Id=cache_id, IfMatch=cf.get_cache_policy(Id=cache_id)["ETag"]),
        "NoSuchCachePolicy"))

    every_id = _origin_request_policy(cf, ctx.unique_name("sim2real-cf-orp-all-"),
                                      {"QueryStringBehavior": "all"})
    assert _UUID_ID.fullmatch(every_id), f"origin request policy Id is not a UUID: {every_id!r}"
    ctx.on_cleanup(_teardown(
        lambda: cf.delete_origin_request_policy(
            Id=every_id, IfMatch=cf.get_origin_request_policy(Id=every_id)["ETag"]),
        "NoSuchOriginRequestPolicy"))
    trimmed_id = _origin_request_policy(cf, ctx.unique_name("sim2real-cf-orp-except-"), {
        "QueryStringBehavior": "allExcept",
        "QueryStrings": {"Quantity": 1, "Items": [_WITHHELD]},
    })
    assert _UUID_ID.fullmatch(trimmed_id), f"origin request policy Id is not a UUID: {trimmed_id!r}"
    assert trimmed_id != every_id, "two origin request policies were given the same Id"
    ctx.on_cleanup(_teardown(
        lambda: cf.delete_origin_request_policy(
            Id=trimmed_id, IfMatch=cf.get_origin_request_policy(Id=trimmed_id)["ETag"]),
        "NoSuchOriginRequestPolicy"))

    stored = cf.get_origin_request_policy_config(Id=trimmed_id)["OriginRequestPolicyConfig"]
    assert stored["QueryStringsConfig"] == {
        "QueryStringBehavior": "allExcept",
        "QueryStrings": {"Quantity": 1, "Items": [_WITHHELD]},
    }, f"the allExcept policy reads back as {stored['QueryStringsConfig']!r}"

    oac_id = cf.create_origin_access_control(OriginAccessControlConfig={
        "Name": ctx.unique_name("sim2real-cf-orp-oac-"),
        "Description": "sim2real origin request query strings",
        "OriginAccessControlOriginType": "s3",
        "SigningBehavior": "always",
        "SigningProtocol": "sigv4",
    })["OriginAccessControl"]["Id"]
    assert _EDGE_ID.fullmatch(oac_id), f"origin access control Id has shape {oac_id!r}"
    ctx.on_cleanup(_teardown(
        lambda: cf.delete_origin_access_control(
            Id=oac_id, IfMatch=cf.get_origin_access_control(Id=oac_id)["ETag"]),
        "NoSuchOriginAccessControl"))

    def behavior(policy_id: str) -> dict:
        return {"TargetOriginId": "bucket", "ViewerProtocolPolicy": "https-only",
                "CachePolicyId": cache_id, "OriginRequestPolicyId": policy_id}

    dist = cf.create_distribution_with_tags(DistributionConfigWithTags={
        "DistributionConfig": {
            "CallerReference": ctx.unique_name("sim2real-cf-orp-ref-"),
            "Comment": "sim2real origin request query strings",
            "Enabled": True,
            "Origins": {"Quantity": 1, "Items": [{
                "Id": "bucket",
                "DomainName": f"{bucket}.s3.{ctx.region}.amazonaws.com",
                "S3OriginConfig": {"OriginAccessIdentity": ""},
                "OriginAccessControlId": oac_id,
            }]},
            "DefaultCacheBehavior": behavior(every_id),
            "CacheBehaviors": {"Quantity": 1, "Items": [
                {"PathPattern": "trimmed/*", **behavior(trimmed_id)}]},
        },
        "Tags": {"Items": [_TAG]},
    })["Distribution"]
    dist_id = dist["Id"]
    ctx.on_cleanup(_teardown(lambda: _retire_distribution(ctx, cf, dist_id), "NoSuchDistribution"))
    assert _EDGE_ID.fullmatch(dist_id), f"distribution Id has shape {dist_id!r}"
    assert re.fullmatch(rf"arn:[^:]+:cloudfront::{ctx.account}:distribution/{dist_id}", dist["ARN"]), (
        "distribution ARN does not name this account and the returned Id")
    label, dot, parent = dist["DomainName"].partition(".")
    assert _EDGE_LABEL.fullmatch(label) and dot and parent, (
        f"distribution DomainName is not a d<alphanumerics> host label under a parent domain: "
        f"{dist['DomainName']!r}")

    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "cloudfront.amazonaws.com"},
            "Action": "s3:GetObject",
            "Resource": f"arn:aws:s3:::{bucket}/*",
            "Condition": {"StringEquals": {"AWS:SourceArn": dist["ARN"]}},
        }],
    }))
    _deployed_etag(ctx, cf, dist_id)

    # Signed origin requests let S3 apply response-* overrides, so each header the viewer sees
    # shows whether its query string reached the origin.
    content_type = f"text/x-{token}"
    language = "mi-NZ"
    disposition = f'attachment; filename="{token}.txt"'
    query = urllib.parse.urlencode({
        "response-content-type": content_type,
        "response-content-language": language,
        _WITHHELD: disposition,
    }, quote_via=urllib.parse.quote)
    edge = ctx.endpoint_url(dist["DomainName"])
    session = requests.Session()

    control = _get_when_served(ctx, session, f"{edge}/every/item.txt?{query}")
    seen = (control.headers.get("Content-Type"), control.headers.get("Content-Language"),
            control.headers.get("Content-Disposition"))
    assert seen == (content_type, language, disposition), (
        f"with every query string forwarded, the origin's overrides came back as {seen!r}")

    trimmed = _get_when_served(ctx, session, f"{edge}/trimmed/item.txt?{query}")
    seen = (trimmed.headers.get("Content-Type"), trimmed.headers.get("Content-Language"),
            trimmed.headers.get("Content-Disposition"))
    assert seen == (content_type, language, None), (
        f"allExcept {_WITHHELD!r}: expected the other overrides applied and no "
        f"Content-Disposition, got {seen!r}")
    assert trimmed.content == body, f"the trimmed path served {trimmed.content[:80]!r}"

    only_withheld = _get_when_served(
        ctx, session,
        f"{edge}/trimmed/item.txt?{urllib.parse.urlencode({_WITHHELD: disposition})}")
    seen = (only_withheld.headers.get("Content-Type"),
            only_withheld.headers.get("Content-Disposition"))
    assert seen == ("text/plain", None), (
        f"a request carrying only the withheld query string got {seen!r} from the origin")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
