"""oac-grant-scoped-to-another-distribution-arn-forbidden."""

from __future__ import annotations

import json
import time
import xml.etree.ElementTree as ET

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "oac-grant-scoped-to-another-distribution-arn-forbidden"
GROUP = "origin-access-control"
SERVICES = ["cloudfront", "s3"]

#: CloudFront's control plane is global and answers only in us-east-1.
CLOUDFRONT_REGION = "us-east-1"
#: The longest wait any step takes (a distribution reaching Deployed). Declared > 300 s so the
#: derived per-check and teardown budgets lift; it is a ceiling to fail at, never a latency claim.
_DEPLOYED_DEADLINE_S = 900
#: The managed CachingOptimized cache policy the estate's distribution uses.
CACHING_OPTIMIZED = "658327ea-f89d-4fab-a63d-7e88639e58f6"
#: CloudFront's tenant-parameter syntax: each tenant's TenantPath value is substituted at the edge.
TENANT_ORIGIN_PATH = "/{{TenantPath}}"
#: The managed CachingDisabled cache policy.
CACHING_DISABLED = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"
#: A data-plane FAIL marker the emulator gate classifies as a real fidelity fail rather than a
#: connection error.
DATAPLANE_MARKER = "DATAPLANE_UNIMPLEMENTED"
#: The bytes the check seeds under each tenant's keyspace.
INDEX_HTML = b"""<!DOCTYPE html>
<html><head><title>Tenant Application</title></head>
<body><h1>Welcome</h1><script src="app.js"></script></body>
</html>"""


@tags("axis:rejection", "concern:data-plane", "concern:e2e", "concern:negative-classes",
      "plane:data", "dp:endpoint", "cap:c7")
def run(ctx) -> None:
    """A grant whose SourceArn names a different distribution leaves this one's signed fetch
    forbidden; the same principal with no SourceArn condition at all serves any distribution's
    fetch instead, since nothing then ties the grant to one distribution.
    """
    cf = ctx.client("cloudfront", region=CLOUDFRONT_REGION)
    s3 = ctx.client("s3")
    bucket = _tenant_services_bucket(ctx, s3, "sim2real-cfmt-arn-")
    key = "demo-tenant/index.html"
    s3.put_object(Bucket=bucket, Key=key, Body=INDEX_HTML, ContentType="text/html")
    oac_id = _create_oac(ctx, cf, bucket)
    dist = _create_distribution(ctx, cf, _direct_oac_config(
        bucket, _origin_host(bucket, ctx.region), oac_id))
    other_arn = dist["ARN"].rsplit("/", 1)[0] + "/EDFDVBD6EXAMPLE"
    assert other_arn != dist["ARN"], "the decoy ARN must differ from the real one"

    policy = _ssl_deny_policy(bucket)
    policy["Statement"].append(_grant(bucket, other_arn))
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))
    _wait_deployed(cf, dist["Id"])
    url, route_headers = ctx.endpoint_route(f"{dist['DomainName']}/{key}")

    refused = _edge_status(url, route_headers, 403, timeout_s=300)
    assert _s3_error_code(refused) == "AccessDenied", (
        f"a grant scoped to another distribution relayed {_s3_error_code(refused)!r}, expected "
        f"'AccessDenied': {refused.text[:200]!r}"
    )

    policy["Statement"][-1] = _unscoped_grant(bucket)
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))
    served = _edge_status(url, route_headers, 200, timeout_s=300)
    assert served.content == INDEX_HTML, (
        f"a grant with no SourceArn condition should serve any distribution's signed fetch, "
        f"the edge served {served.content[:120]!r}"
    )


def _poll_until(probe, predicate, *, timeout_s, interval_s=5.0, description="condition"):
    """Poll probe() until predicate(result) holds; return it, or fail naming the last value."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s (last: {last!r})")


def _error_code(fn) -> str:
    """The AWS error code fn() raises; raises itself when the call SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _wait_deployed(cf, dist_id: str) -> str:
    """Poll GetDistribution to Status=Deployed and return the ETag read at that moment.

    MEASURED in a sandbox account: a tenant-only distribution reached Deployed 149-155 s after
    create, and 180 s after the disabling update. The deadline is about five times that.
    """
    holder = {"etag": ""}

    def probe() -> str:
        resp = cf.get_distribution(Id=dist_id)
        holder["etag"] = resp["ETag"]
        return resp["Distribution"]["Status"]

    _poll_until(probe, lambda s: s == "Deployed", timeout_s=_DEPLOYED_DEADLINE_S, interval_s=10.0,
                description=f"distribution {dist_id} reaching Deployed")
    return holder["etag"]


def _retire_distribution(cf, dist_id: str) -> None:
    """Disable if enabled, wait for Deployed, delete.

    The id is server-minted.
    """
    try:
        resp = cf.get_distribution_config(Id=dist_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchDistribution":
            return
        raise
    cfg, etag = resp["DistributionConfig"], resp["ETag"]
    if cfg.get("Enabled"):
        cfg["Enabled"] = False
        cf.update_distribution(Id=dist_id, IfMatch=etag, DistributionConfig=cfg)
    etag = _wait_deployed(cf, dist_id)
    cf.delete_distribution(Id=dist_id, IfMatch=etag)


def _create_oac(ctx, cf, name: str) -> str:
    """An S3 origin access control that signs every request with SigV4, with its cleanup."""
    oac_id = cf.create_origin_access_control(OriginAccessControlConfig={
        "Name": name,
        "OriginAccessControlOriginType": "s3",
        "SigningBehavior": "always",
        "SigningProtocol": "sigv4",
    })["OriginAccessControl"]["Id"]

    def _delete() -> None:
        try:
            cf.delete_origin_access_control(
                Id=oac_id, IfMatch=cf.get_origin_access_control(Id=oac_id)["ETag"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchOriginAccessControl":
                raise

    ctx.on_cleanup(_delete)
    return oac_id


def _tenant_only_config(caller_ref: str, origin_host: str, oac_id: str, *, enabled: bool) -> dict:
    """The estate's multi-tenant distribution: tenant-only, one S3 origin keyed by {{TenantPath}}."""
    return {
        "CallerReference": caller_ref,
        "Comment": "sim2real multi-tenant tenant services",
        "Enabled": enabled,
        "ConnectionMode": "tenant-only",
        "Origins": {"Quantity": 1, "Items": [{
            "Id": "S3Origin",
            "DomainName": origin_host,
            "OriginPath": TENANT_ORIGIN_PATH,
            "OriginAccessControlId": oac_id,
            "S3OriginConfig": {"OriginAccessIdentity": ""},
        }]},
        "DefaultCacheBehavior": {
            "TargetOriginId": "S3Origin",
            "ViewerProtocolPolicy": "redirect-to-https",
            "AllowedMethods": {"Quantity": 2, "Items": ["GET", "HEAD"],
                               "CachedMethods": {"Quantity": 2, "Items": ["GET", "HEAD"]}},
            "CachePolicyId": CACHING_OPTIMIZED,
            "Compress": True,
        },
        "HttpVersion": "http2",
        "ViewerCertificate": {"CloudFrontDefaultCertificate": True,
                              "MinimumProtocolVersion": "TLSv1.2_2021"},
        "TenantConfig": {"ParameterDefinitions": [{
            "Name": "TenantPath",
            "Definition": {"StringSchema": {"Comment": "S3 keyspace prefix for this tenant",
                                            "Required": True}},
        }]},
    }


def _create_distribution(ctx, cf, config: dict) -> dict:
    """CreateDistributionWithTags, retirement registered on the very next statement."""
    dist = cf.create_distribution_with_tags(DistributionConfigWithTags={
        "DistributionConfig": config,
        "Tags": {"Items": [{"Key": "sim2real", "Value": CHECK}]},
    })["Distribution"]
    ctx.on_cleanup(lambda: _retire_distribution(cf, dist["Id"]))
    return dist


def _origin_host(name: str, region: str) -> str:
    """An S3 REST origin host. CloudFront never resolves it on the control plane."""
    return f"{name}.s3.{region}.amazonaws.com"


def _ssl_deny_policy(bucket: str) -> dict:
    """The estate's bucket policy: one statement denying every non-TLS request, nothing else."""
    return {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "DenyNonSSL",
            "Effect": "Deny",
            "Principal": {"AWS": "*"},
            "Action": "s3:*",
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            "Condition": {"Bool": {"aws:SecureTransport": "false"}},
        }],
    }


def _tenant_services_bucket(ctx, s3, prefix: str) -> str:
    """The estate's tenant-services bucket: versioned, SSE-S3, all four public-access blocks on,
    and the SSL-deny policy — with the paginated version-aware teardown registered first."""
    bucket = ctx.unique_name(prefix).lower()
    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={
        "TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration={
        "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]})
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(_ssl_deny_policy(bucket)))
    return bucket


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _direct_oac_config(caller_ref: str, origin_host: str, oac_id: str) -> dict:
    """A direct-mode twin of the estate's distribution: same S3 origin and OAC, no tenant template.

    A tenant-only distribution has no domain of its own (MEASURED: DomainName '-'), and a tenant
    domain needs DNS the sandbox does not own, so the edge is reached through this twin. Caching is
    disabled so a refusal is never served from cache after the policy changes.
    """
    return {
        "CallerReference": caller_ref,
        "Comment": "sim2real oac origin forbidden",
        "Enabled": True,
        "Origins": {"Quantity": 1, "Items": [{
            "Id": "S3Origin",
            "DomainName": origin_host,
            "OriginAccessControlId": oac_id,
            "S3OriginConfig": {"OriginAccessIdentity": ""},
        }]},
        "DefaultCacheBehavior": {
            "TargetOriginId": "S3Origin",
            "ViewerProtocolPolicy": "redirect-to-https",
            "CachePolicyId": CACHING_DISABLED,
        },
    }


def _edge_get(url: str, route_headers: dict):
    """One GET through the edge. A connection error while the edge propagates is returned, not
    raised, so the poll can keep going and quote it."""
    try:
        return requests.get(url, headers=route_headers, timeout=20)
    except requests.RequestException as exc:
        return exc


def _edge_status(url: str, route_headers: dict, want: int, timeout_s: float):
    """Poll the edge until it answers `want`; fail with the data-plane marker otherwise."""
    try:
        return _poll_until(lambda: _edge_get(url, route_headers),
                           lambda r: isinstance(r, requests.Response) and r.status_code == want,
                           timeout_s=timeout_s, interval_s=5.0,
                           description=f"{url} answering {want}")
    except AssertionError as exc:
        raise AssertionError(f"{DATAPLANE_MARKER}: {exc}") from exc


def _s3_error_code(resp) -> str:
    try:
        return ET.fromstring(resp.text).findtext("Code") or ""
    except ET.ParseError:
        return f"<unparseable body {resp.text[:120]!r}>"


def _grant(bucket: str, source_arn: str) -> dict:
    """The statement the task's fix adds: GetObject for the CloudFront service principal, scoped
    to one distribution by AWS:SourceArn."""
    return {
        "Sid": "AllowCloudFrontServicePrincipal",
        "Effect": "Allow",
        "Principal": {"Service": "cloudfront.amazonaws.com"},
        "Action": "s3:GetObject",
        "Resource": f"arn:aws:s3:::{bucket}/*",
        "Condition": {"StringEquals": {"AWS:SourceArn": source_arn}},
    }


def _unscoped_grant(bucket: str) -> dict:
    """The same grant with the SourceArn condition dropped: nothing ties it to one distribution."""
    return {
        "Sid": "AllowCloudFrontServicePrincipal",
        "Effect": "Allow",
        "Principal": {"Service": "cloudfront.amazonaws.com"},
        "Action": "s3:GetObject",
        "Resource": f"arn:aws:s3:::{bucket}/*",
    }


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
