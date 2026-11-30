"""distribution-config-preserves-omitted-root-object-behaviors-and-functions."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "distribution-config-preserves-omitted-root-object-behaviors-and-functions"
GROUP = "environment-fidelity"
SERVICES = ["cloudfront", "s3"]


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetDistributionConfig and GetDistribution report every omission as an omission, not a
    filled-in default -- DefaultRootObject, CacheBehaviors, FunctionAssociations,
    LambdaFunctionAssociations and CustomErrorResponses all stay empty/zero-quantity."""
    cf = ctx.client("cloudfront")
    bucket = _tenant_bucket(ctx)
    oac_id = _origin_access_control(ctx)
    sent = _distribution_config(ctx, bucket, oac_id, enabled=False)
    created = _create_distribution(ctx, sent)
    did = created["Id"]

    got = cf.get_distribution_config(Id=did)
    cfg = got["DistributionConfig"]
    assert got["ETag"], f"GetDistributionConfig returned no ETag: {got.get('ETag')!r}"

    # The fault, field by field -- the omissions the diagnosis rests on.
    assert cfg["DefaultRootObject"] == "", f"DefaultRootObject reads {cfg['DefaultRootObject']!r}"
    assert cfg["CacheBehaviors"] == {"Quantity": 0}, f"CacheBehaviors reads {cfg['CacheBehaviors']!r}"
    dcb = cfg["DefaultCacheBehavior"]
    assert dcb["FunctionAssociations"] == {"Quantity": 0}, (
        f"FunctionAssociations reads {dcb['FunctionAssociations']!r}"
    )
    assert dcb["LambdaFunctionAssociations"] == {"Quantity": 0}, (
        f"LambdaFunctionAssociations reads {dcb['LambdaFunctionAssociations']!r}"
    )
    assert cfg["CustomErrorResponses"] == {"Quantity": 0}, (
        f"CustomErrorResponses reads {cfg['CustomErrorResponses']!r}"
    )

    # The default behavior's target resolves to exactly one origin: the bucket behind the OAC.
    assert cfg["Origins"]["Quantity"] == 1, f"Origins reads {cfg['Origins']!r}"
    target = [o for o in cfg["Origins"]["Items"] if o["Id"] == dcb["TargetOriginId"]]
    assert len(target) == 1, f"TargetOriginId {dcb['TargetOriginId']!r} resolves to {target!r}"
    origin = target[0]
    assert origin["DomainName"] == sent["Origins"]["Items"][0]["DomainName"], (
        f"origin domain reads {origin['DomainName']!r}"
    )
    assert origin["OriginAccessControlId"] == oac_id, (
        f"origin OAC reads {origin['OriginAccessControlId']!r}, created {oac_id!r}"
    )
    assert origin["S3OriginConfig"]["OriginAccessIdentity"] == "", (
        f"an OAC origin reports a legacy identity {origin['S3OriginConfig']!r}"
    )
    assert origin.get("OriginPath", "") == "", f"OriginPath reads {origin.get('OriginPath')!r}"

    # Declared values survive.
    assert (cfg["HttpVersion"], cfg["IsIPV6Enabled"], cfg["Enabled"]) == ("http2", False, False), (
        f"HttpVersion/IsIPV6Enabled/Enabled read {cfg['HttpVersion']!r}/{cfg['IsIPV6Enabled']!r}/"
        f"{cfg['Enabled']!r}"
    )
    assert (dcb["ViewerProtocolPolicy"], dcb["CachePolicyId"], dcb["Compress"]) == (
        "redirect-to-https", _CACHING_OPTIMIZED, True), (
        f"default behavior reads {dcb['ViewerProtocolPolicy']!r}/{dcb['CachePolicyId']!r}/"
        f"{dcb['Compress']!r}"
    )
    allowed = dcb["AllowedMethods"]
    assert sorted(allowed["Items"]) == ["GET", "HEAD", "OPTIONS"], f"AllowedMethods {allowed!r}"
    assert sorted(allowed["CachedMethods"]["Items"]) == ["GET", "HEAD"], f"CachedMethods {allowed!r}"

    # The same document is what GetDistribution embeds, under the same ETag.
    full = cf.get_distribution(Id=did)
    assert full["ETag"] == got["ETag"], f"ETags differ: {full['ETag']!r} vs {got['ETag']!r}"
    assert full["Distribution"]["DistributionConfig"]["DefaultRootObject"] == "", (
        f"GetDistribution's root object reads "
        f"{full['Distribution']['DistributionConfig']['DefaultRootObject']!r}"
    )


#: AWS's managed "CachingOptimized" cache policy id.
_CACHING_OPTIMIZED = "658327ea-f89d-4fab-a63d-7e88639e58f6"
#: Create -> Deployed and disable -> Deployed each take about three minutes; the deadline is the
#: tail. Declaring it also lifts the suite's per-check and cleanup budgets.
_DEPLOYED_DEADLINE_S = 900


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
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [
        {"Key": "sim2real:managed", "Value": "true"},
    ]})
    return bucket


def _bucket_origin_domain(ctx, bucket: str) -> str:
    """The bucket's regional domain -- what the stack hands CloudFront as `bucketRegionalDomainName`."""
    return f"{bucket}.s3.{ctx.region}.amazonaws.com"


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


def _distribution_config(ctx, bucket: str, oac_id: str, *, enabled: bool) -> dict:
    """One S3 origin through the OAC, a single default behavior, NO default root object, NO extra
    cache behaviors, NO function associations."""
    behavior = {
        "TargetOriginId": "S3Origin",
        "ViewerProtocolPolicy": "redirect-to-https",
        "CachePolicyId": _CACHING_OPTIMIZED,
        "Compress": True,
        "AllowedMethods": {"Quantity": 3, "Items": ["GET", "HEAD", "OPTIONS"],
                           "CachedMethods": {"Quantity": 2, "Items": ["GET", "HEAD"]}},
    }
    return {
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


def _create_distribution(ctx, cfg: dict) -> dict:
    """CreateDistributionWithTags, not CreateDistribution: tagged at creation so a tag search
    finds it even if cleanup is abandoned mid-poll."""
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
