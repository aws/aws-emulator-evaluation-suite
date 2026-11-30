"""origin-access-control-in-use-moves-to-the-oac-an-update-swaps-in."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "origin-access-control-in-use-moves-to-the-oac-an-update-swaps-in"
GROUP = "origin-error-edge"
SERVICES = ["cloudfront", "s3"]

_IN_USE = ("OriginAccessControlInUse", "The CloudFront origin access control is still being used.")
_GONE = ("NoSuchOriginAccessControl", "The specified origin access control does not exist.")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An UpdateDistribution that swaps the S3 origin from OAC A to OAC B releases A: A's delete,
    refused OriginAccessControlInUse before the swap, then succeeds while the distribution still
    exists, and B now refuses deletion the same way, so the in-use lock follows the live config.
    """
    cf = ctx.client("cloudfront")
    bucket = _tenant_bucket(ctx)
    oac_a = _origin_access_control(ctx)
    oac_b = _origin_access_control(ctx)
    did = _create_distribution(ctx, _distribution_config(ctx, bucket, oac_a, enabled=False))["Id"]

    def delete_oac(oac_id: str) -> None:
        cf.delete_origin_access_control(
            Id=oac_id, IfMatch=cf.get_origin_access_control(Id=oac_id)["ETag"])

    got = _error(lambda: delete_oac(oac_a))
    assert got == _IN_USE, f"deleting the referenced OAC A returned {got!r}, expected {_IN_USE!r}"
    assert cf.get_origin_access_control(Id=oac_a)["OriginAccessControl"]["Id"] == oac_a, (
        "the refused delete removed OAC A"
    )

    current = cf.get_distribution_config(Id=did)
    body = current["DistributionConfig"]
    body["Origins"]["Items"][0]["OriginAccessControlId"] = oac_b
    cf.update_distribution(Id=did, IfMatch=current["ETag"], DistributionConfig=body)
    origin = cf.get_distribution_config(Id=did)["DistributionConfig"]["Origins"]["Items"][0]
    assert origin["OriginAccessControlId"] == oac_b, (
        f"after the swap the origin names OAC {origin['OriginAccessControlId']!r}, expected B"
    )

    # The release may lag the update; retry only the in-use refusal, never anything else.
    deadline = time.monotonic() + _DEPLOYED_DEADLINE_S
    while True:
        try:
            delete_oac(oac_a)
            break
        except ClientError as exc:
            seen = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            if seen != _IN_USE or time.monotonic() > deadline:
                raise
        time.sleep(2)
    got = _error(lambda: cf.get_origin_access_control(Id=oac_a))
    assert got == _GONE, f"after its delete OAC A reads {got!r}, expected {_GONE!r}"
    assert cf.get_distribution(Id=did)["Distribution"]["Id"] == did, (
        "the distribution must still exist: A was released by the swap, not by a delete"
    )

    got = _error(lambda: delete_oac(oac_b))
    assert got == _IN_USE, f"deleting OAC B after the swap returned {got!r}, expected {_IN_USE!r}"


def _error(fn) -> tuple[str, str]:
    """(code, message) of the AWS error fn() raises; raises itself when the call SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")


#: AWS's managed "CachingOptimized" cache policy.
_CACHING_OPTIMIZED = "658327ea-f89d-4fab-a63d-7e88639e58f6"
#: Create -> Deployed and disable -> Deployed each take a few minutes; the deadline is the tail.
_DEPLOYED_DEADLINE_S = 900


def _tenant_bucket(ctx) -> str:
    """The tenant bucket: versioned, SSE-S3, every public access path blocked."""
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
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [
        {"Key": "sim2real:managed", "Value": "true"},
    ]})
    return bucket


def _bucket_origin_domain(ctx, bucket: str) -> str:
    """The bucket's regional domain, the S3 origin form CloudFront takes."""
    return f"{bucket}.s3.{ctx.region}.amazonaws.com"


def _origin_access_control(ctx) -> str:
    """An S3 origin access control: always sign, SigV4."""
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
    """One S3 origin through the OAC and a single default behavior, optionally with a root object
    and a viewer-request function."""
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
        "Comment": CHECK,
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
    """CreateDistributionWithTags, not CreateDistribution: tagged at creation so a tag-search
    sweep finds it even if cleanup is abandoned mid-poll."""
    cf = ctx.client("cloudfront")
    resp = cf.create_distribution_with_tags(DistributionConfigWithTags={
        "DistributionConfig": cfg,
        "Tags": {"Items": [{"Key": "sim2real:managed", "Value": "true"}]},
    })["Distribution"]
    ctx.on_cleanup(lambda: _delete_distribution(ctx, resp["Id"]))
    return resp


def _delete_distribution(ctx, did: str) -> None:
    """Disable if enabled, wait for Deployed, delete with the current ETag; raises if it survives."""
    cf = ctx.client("cloudfront")
    deadline = time.monotonic() + _DEPLOYED_DEADLINE_S
    while time.monotonic() < deadline:
        try:
            got = cf.get_distribution(Id=did)
            cfg = got["Distribution"]["DistributionConfig"]
            if cfg["Enabled"]:
                cfg["Enabled"] = False
                cf.update_distribution(Id=did, IfMatch=got["ETag"], DistributionConfig=cfg)
            elif got["Distribution"]["Status"] == "Deployed":
                cf.delete_distribution(Id=did, IfMatch=got["ETag"])
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchDistribution":
                return
            # A concurrent change rotated the ETag, or the disable has not deployed yet: retry.
            if code not in ("DistributionNotDisabled", "PreconditionFailed"):
                raise
        time.sleep(10)
    raise AssertionError(f"distribution {did} not deleted within {_DEPLOYED_DEADLINE_S}s")


def _drop_oac(ctx, oac_id: str) -> None:
    """Delete the OAC; only NoSuchOriginAccessControl means it is already gone."""
    cf = ctx.client("cloudfront")
    try:
        etag = cf.get_origin_access_control(Id=oac_id)["ETag"]
        cf.delete_origin_access_control(Id=oac_id, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchOriginAccessControl":
            raise


def _drop_bucket(ctx, bucket: str) -> None:
    """Delete every version and delete marker, then the bucket; only NoSuchBucket means gone."""
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
