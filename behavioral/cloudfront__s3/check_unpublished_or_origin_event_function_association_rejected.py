"""unpublished-or-origin-event-function-association-rejected."""

from __future__ import annotations

import json
import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unpublished-or-origin-event-function-association-rejected"
GROUP = "origin-error-fix"
SERVICES = ["cloudfront", "s3"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """An unpublished function is InvalidArgument and origin-request is MalformedXML, neither
    changing FunctionAssociations; published at viewer-request it is accepted and round-trips,
    and the associated function then refuses deletion with FunctionInUse."""
    cf = ctx.client("cloudfront")
    bucket = _tenant_bucket(ctx)
    fn_name, fn_arn = _rewrite_function(ctx, publish=False)
    oac_id = _origin_access_control(ctx)
    created = _create_distribution(ctx, _distribution_config(ctx, bucket, oac_id, enabled=False))
    did = created["Id"]

    def _attempt(event_type: str) -> tuple[str, str]:
        cur = cf.get_distribution_config(Id=did)
        body = cur["DistributionConfig"]
        body["DefaultCacheBehavior"]["FunctionAssociations"] = {"Quantity": 1, "Items": [
            {"FunctionARN": fn_arn, "EventType": event_type}]}
        return _error(lambda: cf.update_distribution(Id=did, IfMatch=cur["ETag"],
                                                     DistributionConfig=body))

    code, message = _attempt("viewer-request")
    assert code == "InvalidArgument", f"associating an UNPUBLISHED function returned {code!r}"
    want = (f"The parameter FunctionAssociationArn is invalid; {fn_name} was not found or is not "
            f"published.")
    assert message == want, f"the unpublished-function refusal said {message!r}, expected {want!r}"
    after = cf.get_distribution_config(Id=did)["DistributionConfig"]["DefaultCacheBehavior"]
    assert after["FunctionAssociations"] == {"Quantity": 0}, (
        f"a refused association still changed the behavior: {after['FunctionAssociations']!r}"
    )

    etag = cf.describe_function(Name=fn_name)["ETag"]
    cf.publish_function(Name=fn_name, IfMatch=etag)
    code, message = _attempt("origin-request")
    assert code == "MalformedXML", f"a CloudFront Function at origin-request returned {code!r}"
    want = ("1 validation errors detected: Value 'origin-request' at "
            "'distributionConfig.defaultCacheBehavior.functionAssociations.items.1.member.eventType' "
            "failed to satisfy constraint: Member must satisfy value set: "
            "[viewer-request, viewer-response]")
    assert message == want, f"the origin-request refusal said {message!r}, expected {want!r}"
    after = cf.get_distribution_config(Id=did)["DistributionConfig"]["DefaultCacheBehavior"]
    assert after["FunctionAssociations"] == {"Quantity": 0}, (
        f"a refused origin-request association changed the behavior: {after['FunctionAssociations']!r}"
    )

    # Positive control: published + viewer-request is accepted and reads back.
    cur = cf.get_distribution_config(Id=did)
    body = cur["DistributionConfig"]
    body["DefaultCacheBehavior"]["FunctionAssociations"] = {"Quantity": 1, "Items": [
        {"FunctionARN": fn_arn, "EventType": "viewer-request"}]}
    cf.update_distribution(Id=did, IfMatch=cur["ETag"], DistributionConfig=body)
    after = cf.get_distribution_config(Id=did)["DistributionConfig"]["DefaultCacheBehavior"]
    assoc = [(a["FunctionARN"], a["EventType"]) for a in after["FunctionAssociations"].get("Items") or []]
    assert assoc == [(fn_arn, "viewer-request")], f"the accepted association reads back {assoc!r}"
    live = cf.describe_function(Name=fn_name, Stage="LIVE")["FunctionSummary"]
    assert live["FunctionMetadata"]["Stage"] == "LIVE", f"LIVE describe reads {live!r}"

    etag = cf.describe_function(Name=fn_name)["ETag"]
    code, message = _error(lambda: cf.delete_function(Name=fn_name, IfMatch=etag))
    assert code == "FunctionInUse", f"deleting an associated function returned {code!r}"
    want = f"Cannot delete function {fn_name}, it is in use by 1 distributions"
    assert message == want, f"deleting the associated function said {message!r}, expected {want!r}"


def _error(fn) -> tuple[str, str]:
    """The AWS error (code, message) fn() raises; raises itself when the call SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


# ===== helpers =====
#: AWS's managed "CachingOptimized" cache policy -- the id the scenario's CfnDistribution pins.
_CACHING_OPTIMIZED = "658327ea-f89d-4fab-a63d-7e88639e58f6"
#: Create -> Deployed and disable -> Deployed each take about three minutes; the deadline
#: is the tail.
_DEPLOYED_DEADLINE_S = 900
#: A just-deployed distribution's hostname can take a little while to resolve and serve.
_EDGE_DEADLINE_S = 300


def _index_html(tenant_id: str) -> str:
    """The page the scenario's ProvisionKeyspaceFunction writes to <tenant>/index.html, byte for byte."""
    return f"""<!DOCTYPE html>
<html>
<head>
    <title>Tenant: {tenant_id}</title>
    <script src="app.js"></script>
</head>
<body>
    <h1>Welcome to {tenant_id}</h1>
    <p>This is your tenant application.</p>
    <div id="tenant-info"></div>
</body>
</html>"""


def _app_js(tenant_id: str) -> str:
    """The script the scenario's ProvisionKeyspaceFunction writes to <tenant>/app.js, byte for byte."""
    return f"""
document.addEventListener('DOMContentLoaded', function() {{
    document.getElementById('tenant-info').innerHTML = 
        '<p>Tenant ID: {tenant_id}</p>' +
        '<p>Loaded at: ' + new Date().toISOString() + '</p>';
}});
"""


def _tenant_bucket(ctx) -> str:
    """The stack's TenantServicesBucket: versioned, SSE-S3, every public access path blocked."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-cf-tenant-")
    kw = {"Bucket": bucket}
    # us-east-1 alone REJECTS an explicit LocationConstraint, so only that value is special-cased.
    if ctx.region != "us-east-1":
        kw["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kw)
    ctx.on_cleanup(lambda: _drop_bucket(ctx, bucket))
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
    })
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration={
        "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}],
    })
    return bucket


def _bucket_origin_domain(ctx, bucket: str) -> str:
    """The bucket's regional domain -- what the stack hands CloudFront as `bucketRegionalDomainName`."""
    return f"{bucket}.s3.{ctx.region}.amazonaws.com"


def _grant_cloudfront(ctx, bucket: str, *, list_bucket: bool = False) -> None:
    """The stack's AllowCloudFrontServicePrincipal statement: GetObject for any distribution of the
    account. `list_bucket` adds s3:ListBucket on the bucket itself, which the stack does NOT grant."""
    statements = [{
        "Sid": "AllowCloudFrontServicePrincipal", "Effect": "Allow",
        "Principal": {"Service": "cloudfront.amazonaws.com"},
        "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*",
        "Condition": {"StringLike": {"AWS:SourceArn": f"arn:aws:cloudfront::{ctx.account}:distribution/*"}},
    }]
    if list_bucket:
        statements.append({
            "Sid": "AllowCloudFrontList", "Effect": "Allow",
            "Principal": {"Service": "cloudfront.amazonaws.com"},
            "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}",
            "Condition": {"StringLike": {"AWS:SourceArn": f"arn:aws:cloudfront::{ctx.account}:distribution/*"}},
        })
    ctx.client("s3").put_bucket_policy(
        Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": statements}))


def _seed_tenant(ctx, bucket: str, tenant_id: str) -> None:
    """What ProvisionKeyspaceFunction uploads for one tenant (the 'S3 objects are there' premise)."""
    s3 = ctx.client("s3")
    s3.put_object(Bucket=bucket, Key=f"{tenant_id}/index.html",
                  Body=_index_html(tenant_id).encode("utf-8"), ContentType="text/html")
    s3.put_object(Bucket=bucket, Key=f"{tenant_id}/app.js",
                  Body=_app_js(tenant_id).encode("utf-8"), ContentType="application/javascript")


def _origin_access_control(ctx) -> str:
    """The stack's TenantOAC: S3 origin type, always sign, SigV4."""
    cf = ctx.client("cloudfront")
    oac = cf.create_origin_access_control(OriginAccessControlConfig={
        "Name": ctx.unique_name("sim2real-cf-oac-"),
        "OriginAccessControlOriginType": "s3",
        "SigningBehavior": "always",
        "SigningProtocol": "sigv4",
    })["OriginAccessControl"]
    # Registered BEFORE the distribution's net, so LIFO deletes the distribution first: an OAC a
    # distribution still references refuses deletion with OriginAccessControlInUse.
    ctx.on_cleanup(lambda: _drop_oac(ctx, oac["Id"]))
    return oac["Id"]


def _distribution_config(ctx, bucket: str, oac_id: str, *, enabled: bool,
                         root_object: str = "", function_arn: str = "") -> dict:
    """The stack's MultiTenantDistribution, field for field: one S3 origin through the OAC, a single
    default behavior, NO default root object, NO extra cache behaviors, NO function associations."""
    behavior = {
        "TargetOriginId": "S3Origin",
        "ViewerProtocolPolicy": "redirect-to-https",
        "CachePolicyId": _CACHING_OPTIMIZED,
        "Compress": True,
        "AllowedMethods": {"Quantity": 3, "Items": ["GET", "HEAD", "OPTIONS"],
                           "CachedMethods": {"Quantity": 2, "Items": ["GET", "HEAD"]}},
    }
    if function_arn:
        behavior["FunctionAssociations"] = {"Quantity": 1, "Items": [
            {"FunctionARN": function_arn, "EventType": "viewer-request"}]}
    cfg = {
        "CallerReference": ctx.unique_name("sim2real-cf-ref-"),
        "Comment": "sim2real multi-tenant distribution",
        "Enabled": enabled,
        "Origins": {"Quantity": 1, "Items": [{
            "Id": "S3Origin",
            "DomainName": _bucket_origin_domain(ctx, bucket),
            "OriginAccessControlId": oac_id,
            "S3OriginConfig": {"OriginAccessIdentity": ""},
        }]},
        "DefaultCacheBehavior": behavior,
        "HttpVersion": "http2",
        "IsIPV6Enabled": False,
    }
    if root_object:
        cfg["DefaultRootObject"] = root_object
    return cfg


def _create_distribution(ctx, cfg: dict) -> dict:
    cf = ctx.client("cloudfront")
    resp = cf.create_distribution(DistributionConfig=cfg)["Distribution"]
    ctx.on_cleanup(lambda: _delete_distribution(ctx, resp["Id"]))
    return resp


def _wait_deployed(cf, did: str) -> dict:
    deadline = time.monotonic() + _DEPLOYED_DEADLINE_S
    while True:
        got = cf.get_distribution(Id=did)
        if got["Distribution"]["Status"] == "Deployed":
            return got
        assert time.monotonic() < deadline, (
            f"distribution {did} did not reach Deployed within {_DEPLOYED_DEADLINE_S}s "
            f"(status {got['Distribution']['Status']!r})"
        )
        time.sleep(2)


def _delete_distribution(ctx, did: str) -> None:
    """Disable (if needed), wait for the change to deploy, delete. A failure raises."""
    cf = ctx.client("cloudfront")
    deadline = time.monotonic() + _DEPLOYED_DEADLINE_S
    try:
        while True:
            try:
                got = cf.get_distribution(Id=did)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "NoSuchDistribution":
                    return
                raise
            dist = got["Distribution"]
            if dist["DistributionConfig"]["Enabled"]:
                cfg = cf.get_distribution_config(Id=did)
                body = cfg["DistributionConfig"]
                body["Enabled"] = False
                cf.update_distribution(Id=did, DistributionConfig=body, IfMatch=cfg["ETag"])
            elif dist["Status"] == "Deployed":
                cf.delete_distribution(Id=did, IfMatch=got["ETag"])
                return
            if time.monotonic() > deadline:
                raise RuntimeError(f"cloudfront distribution {did} not deletable within "
                                   f"{_DEPLOYED_DEADLINE_S}s (status {dist['Status']!r})")
            time.sleep(10)
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if teardown_code not in ("NoSuchDistribution",):
            raise RuntimeError(
                f"cloudfront distribution {did}: {type(exc).__name__}: {exc}"
            ) from exc


def _drop_oac(ctx, oac_id: str) -> None:
    cf = ctx.client("cloudfront")
    try:
        etag = cf.get_origin_access_control(Id=oac_id)["ETag"]
        cf.delete_origin_access_control(Id=oac_id, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchOriginAccessControl":
            raise RuntimeError(f"origin access control {oac_id}: {exc}") from exc
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError(
            f"origin access control {oac_id}: {type(exc).__name__}: {exc}"
        ) from exc


def _empty_bucket(ctx, bucket: str) -> int:
    """Delete every version and delete marker; return how many remain (-1 on failure)."""
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        left = 0
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            left += len(page.get("Versions") or []) + len(page.get("DeleteMarkers") or [])
        return left
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return 0
        raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError(f"could not empty {bucket}: {type(exc).__name__}: {exc}") from exc
    return -1


def _drop_bucket(ctx, bucket: str) -> None:
    if _empty_bucket(ctx, bucket) != 0:
        raise RuntimeError(f"bucket {bucket} not empty; delete skipped")
    try:
        ctx.client("s3").delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


#: The rewrite fix: a viewer-request CloudFront Function that maps a
#: directory-style URI onto its index document before the request reaches the S3 REST origin.
_REWRITE_SRC = """function handler(event) {
    var request = event.request;
    var uri = request.uri;
    if (uri.endsWith('/')) {
        request.uri += 'index.html';
    } else if (!uri.includes('.')) {
        request.uri += '/index.html';
    }
    return request;
}
"""


def _rewrite_function(ctx, *, publish: bool) -> tuple[str, str]:
    """Create the rewrite function (DEVELOPMENT stage); optionally publish it. Returns (name, ARN)."""
    cf = ctx.client("cloudfront")
    name = ctx.unique_name("sim2real-cf-rewrite-")
    made = cf.create_function(Name=name, FunctionConfig={
        "Comment": "rewrite /tenant/ to /tenant/index.html", "Runtime": "cloudfront-js-2.0",
    }, FunctionCode=_REWRITE_SRC.encode("utf-8"))
    # Registered BEFORE any distribution that will reference it: LIFO then deletes the distribution
    # first, and an associated function refuses deletion.
    ctx.on_cleanup(lambda: _drop_function(ctx, name))
    arn = made["FunctionSummary"]["FunctionMetadata"]["FunctionARN"]
    if publish:
        cf.publish_function(Name=name, IfMatch=made["ETag"])
    return name, arn


def _drop_function(ctx, name: str) -> None:
    cf = ctx.client("cloudfront")
    try:
        etag = cf.describe_function(Name=name)["ETag"]
        cf.delete_function(Name=name, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchFunctionExists":
            raise RuntimeError(f"cloudfront function {name}: {exc}") from exc
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError(
            f"cloudfront function {name}: {type(exc).__name__}: {exc}"
        ) from exc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
