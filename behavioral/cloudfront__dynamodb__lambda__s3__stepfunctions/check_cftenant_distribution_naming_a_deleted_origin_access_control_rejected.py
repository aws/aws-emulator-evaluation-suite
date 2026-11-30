"""cftenant-distribution-naming-a-deleted-origin-access-control-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cftenant-distribution-naming-a-deleted-origin-access-control-rejected"
GROUP = "validation"
SERVICES = ["cloudfront", "dynamodb", "lambda", "s3", "stepfunctions"]

#: A disabled distribution measured Deployed in ~3 min; the deadline is the tail, and it lifts the
#: suite's per-check and cleanup budgets. A ceiling to fail at, never an asserted latency.
_DEPLOYED_DEADLINE_S = 900
#: AWS's managed "CachingOptimized" cache policy.
_CACHING_OPTIMIZED = "658327ea-f89d-4fab-a63d-7e88639e58f6"


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDistribution refuses a tenant distribution whose S3 origin names a deleted OAC with
    InvalidOriginAccessControl and creates nothing; the identical config naming a live OAC is
    accepted and reads back with that OAC on the origin.
    """
    cf, s3 = ctx.client("cloudfront"), ctx.client("s3")
    bucket = _tenant_bucket(ctx, s3)
    origin_domain = f"{bucket}.s3.{ctx.region}.amazonaws.com"
    live = _oac(ctx, cf)
    # Created and deleted here, so the refusal is about liveness, not syntax.
    dead = _oac(ctx, cf)
    cf.delete_origin_access_control(Id=dead, IfMatch=cf.get_origin_access_control(Id=dead)["ETag"])
    gone, gone_msg = _refusal(lambda: cf.get_origin_access_control(Id=dead))
    assert gone == "NoSuchOriginAccessControl", f"the deleted OAC should read NoSuchOriginAccessControl, reads {gone!r}"
    assert gone_msg == "The specified origin access control does not exist.", (
        f"expected the exact NoSuchOriginAccessControl message, got {gone_msg!r}")

    bad_comment = ctx.unique_name("sim2real-cftenant-refused-")
    code, msg = _refusal(lambda: cf.create_distribution(
        DistributionConfig=_config(ctx, origin_domain, dead, bad_comment)))
    assert code == "InvalidOriginAccessControl", (
        f"an origin naming a deleted OAC should be InvalidOriginAccessControl, got {code!r}: {msg[:200]!r}")
    assert msg == "The specified origin access control does not exist or is not valid.", (
        f"expected the exact InvalidOriginAccessControl message, got {msg!r}")
    assert bad_comment not in _comments(cf), "the refused distribution must not be listed"

    # Positive control: the identical config naming the live OAC.
    created = cf.create_distribution(DistributionConfig=_config(
        ctx, origin_domain, live, ctx.unique_name("sim2real-cftenant-control-")))["Distribution"]
    ctx.on_cleanup(lambda: _delete_distribution(cf, created["Id"]))
    cfg = cf.get_distribution_config(Id=created["Id"])["DistributionConfig"]
    origins = [(o["DomainName"], o["OriginAccessControlId"]) for o in cfg["Origins"]["Items"]]
    assert origins == [(origin_domain, live)], (
        f"the control distribution's origin should be the tenant bucket through {live}, reads {origins!r}")
    assert (cfg["Enabled"], cfg.get("DefaultRootObject")) == (False, ""), (
        f"the control should read back disabled with no root object, reads {cfg['Enabled']!r} "
        f"{cfg.get('DefaultRootObject')!r}")


def _config(ctx, origin_domain: str, oac_id: str, comment: str) -> dict:
    """The stack's MultiTenantDistribution, disabled: one S3 origin through the OAC, one default
    behavior, NO default root object, NO extra behaviors, NO function associations."""
    return {
        "CallerReference": ctx.unique_name("sim2real-cftenant-ref-"),
        "Comment": comment,
        "Enabled": False,
        "Origins": {"Quantity": 1, "Items": [{
            "Id": "S3Origin", "DomainName": origin_domain, "OriginAccessControlId": oac_id,
            "S3OriginConfig": {"OriginAccessIdentity": ""}}]},
        "DefaultCacheBehavior": {
            "TargetOriginId": "S3Origin", "ViewerProtocolPolicy": "redirect-to-https",
            "CachePolicyId": _CACHING_OPTIMIZED, "Compress": True,
            "AllowedMethods": {"Quantity": 3, "Items": ["GET", "HEAD", "OPTIONS"],
                               "CachedMethods": {"Quantity": 2, "Items": ["GET", "HEAD"]}}},
        "HttpVersion": "http2",
        "IsIPV6Enabled": False,
    }


def _tenant_bucket(ctx, s3) -> str:
    """The stack's TenantServicesBucket (public access blocked); it stays empty."""
    bucket = ctx.unique_name("sim2real-cftenant-")
    kw = {"Bucket": bucket}
    # us-east-1 alone REJECTS an explicit LocationConstraint, so only that value is special-cased.
    if ctx.region != "us-east-1":
        kw["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kw)
    ctx.on_cleanup(lambda: _quiet(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [
        {"Key": "sim2real", "Value": "true"}, {"Key": "sim2real:check", "Value": CHECK}]})
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True,
        "RestrictPublicBuckets": True})
    return bucket


def _oac(ctx, cf) -> str:
    """The stack's TenantOAC shape: S3 origin type, always sign, SigV4. Its delete is registered
    BEFORE any distribution's, so LIFO removes the distribution first (an OAC in use refuses)."""
    oac = cf.create_origin_access_control(OriginAccessControlConfig={
        "Name": ctx.unique_name("sim2real-cftenant-oac-"), "OriginAccessControlOriginType": "s3",
        "SigningBehavior": "always", "SigningProtocol": "sigv4"})["OriginAccessControl"]
    ctx.on_cleanup(lambda: _drop_oac(cf, oac["Id"]))
    return oac["Id"]


def _comments(cf) -> list[str]:
    out: list[str] = []
    for page in cf.get_paginator("list_distributions").paginate():
        out.extend(d["Comment"] for d in (page["DistributionList"].get("Items") or []))
    return out


def _delete_distribution(cf, did: str) -> None:
    """Wait for the (disabled) distribution to deploy, then delete it; one not deletable in time raises."""
    deadline = time.monotonic() + _DEPLOYED_DEADLINE_S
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
            raise RuntimeError(f"cloudfront distribution {did} not deletable within {_DEPLOYED_DEADLINE_S}s "
                               f"(status {dist['Status']!r})")
        time.sleep(10)  # a disabled distribution must finish deploying before it can be deleted


def _drop_oac(cf, oac_id: str) -> None:
    """Delete the OAC; a just-deleted distribution can still hold it briefly, so OriginAccessControlInUse
    is retried (bounded)."""
    deadline = time.monotonic() + _DEPLOYED_DEADLINE_S
    while True:
        try:
            cf.delete_origin_access_control(Id=oac_id, IfMatch=cf.get_origin_access_control(Id=oac_id)["ETag"])
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchOriginAccessControl":
                return
            if code != "OriginAccessControlInUse" or time.monotonic() > deadline:
                raise
        time.sleep(10)


def _quiet(fn, gone_code):
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != gone_code:
            raise


def _refusal(fn):
    """(code, message) of the error fn() raises; RAISES if fn() succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call was expected to be refused, but it succeeded")


def _code(fn) -> str:
    """The error code fn() raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
