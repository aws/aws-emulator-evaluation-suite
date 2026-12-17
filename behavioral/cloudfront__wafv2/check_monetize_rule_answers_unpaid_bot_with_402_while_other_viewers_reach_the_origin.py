"""monetize-rule-answers-unpaid-bot-with-402-while-other-viewers-reach-the-origin."""
from __future__ import annotations

import base64
import json
import re
import secrets
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "monetize-rule-answers-unpaid-bot-with-402-while-other-viewers-reach-the-origin"
GROUP = "cross-service"
SERVICES = ["cloudfront", "wafv2"]

# CLOUDFRONT-scope web ACLs and distributions are managed through the us-east-1 endpoint.
_GLOBAL = "us-east-1"
# AWS managed cache policy "Managed-CachingDisabled": every allowed viewer request reaches the origin.
_NO_CACHE_POLICY = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"
_WALLET = "0x0000000000000000000000000000000000000402"
_BASE_PRICE = "0.002"
_MULTIPLIER = "3"
_KEY = "notes/entry.txt"


def _wait_budget(ctx, floor_s: float, reserve_s: float = 60.0) -> float:
    left = ctx.time_left()
    return max(floor_s, (left if left is not None else 900.0) - reserve_s)


def _poll(probe, done, *, budget_s: float, what: str):
    """Call ``probe`` until ``done`` holds on its result, backing off from 2 s; raise on timeout."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    last = None
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() + pause > deadline:
            raise AssertionError(f"{what}: not reached within {budget_s:.0f}s, last saw {last!r}")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _viewer_get(url: str, headers: dict, verify):
    """One viewer GET; a connection failure is returned as its class name so a poll can go on."""
    try:
        return requests.get(url, headers=headers, timeout=20, verify=verify, allow_redirects=False)
    except requests.RequestException as exc:
        return type(exc).__name__


def _status(resp) -> object:
    return resp.status_code if isinstance(resp, requests.Response) else resp


def _describe(resp) -> dict:
    return {
        "status": resp.status_code,
        "headers": {k.lower(): v for k, v in resp.headers.items()},
        "body": resp.text[:1500],
    }


def _decode_requirements(value: str) -> dict:
    padded = value + "=" * (-len(value) % 4)
    return json.loads(base64.b64decode(padded))


def _web_acl_rules(origin_key: str) -> list:
    def header_is(name: str, value: str) -> dict:
        return {"ByteMatchStatement": {
            "FieldToMatch": {"SingleHeader": {"Name": name}},
            "SearchString": value.encode(),
            "PositionalConstraint": "EXACTLY",
            "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
        }}

    def visibility(metric: str) -> dict:
        return {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
                "MetricName": metric}

    return [
        {"Name": "charge-agents", "Priority": 0, "Statement": header_is("x-agent", "bot"),
         "Action": {"Monetize": {"PriceMultiplier": _MULTIPLIER}},
         "VisibilityConfig": visibility("charge-agents")},
        {"Name": "admit-key-holders", "Priority": 1,
         "Statement": header_is("x-origin-key", origin_key),
         "Action": {"Allow": {}}, "VisibilityConfig": visibility("admit-key-holders")},
    ]


def _delete_web_acl(ctx, waf, name: str, acl_id: str) -> None:
    attempt = 0
    while True:
        try:
            token = waf.get_web_acl(Name=name, Scope="CLOUDFRONT", Id=acl_id)["LockToken"]
            waf.delete_web_acl(Name=name, Scope="CLOUDFRONT", Id=acl_id, LockToken=token)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "WAFNonexistentItemException":
                return
            # The deleted distribution's association is released shortly after it is gone.
            if code not in ("WAFAssociatedItemException", "WAFOptimisticLockException") or attempt >= 8:
                raise
            attempt += 1
            time.sleep(min(2 ** attempt, 30))

    def gone():
        try:
            waf.get_web_acl(Name=name, Scope="CLOUDFRONT", Id=acl_id)
            return "present"
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "WAFNonexistentItemException":
                return "gone"
            raise

    _poll(gone, lambda s: s == "gone", budget_s=_wait_budget(ctx, 30.0, 10.0),
          what=f"web ACL {name} reading not found")


def _retire_distribution(ctx, cf, dist_id: str) -> None:
    try:
        current = cf.get_distribution_config(Id=dist_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchDistribution":
            return
        raise
    config, etag = current["DistributionConfig"], current["ETag"]
    if config["Enabled"]:
        config["Enabled"] = False
        etag = cf.update_distribution(Id=dist_id, IfMatch=etag, DistributionConfig=config)["ETag"]
    _poll(lambda: cf.get_distribution(Id=dist_id)["Distribution"]["Status"],
          lambda s: s == "Deployed", budget_s=_wait_budget(ctx, 120.0, 120.0),
          what=f"disabled distribution {dist_id} reaching Deployed")
    cf.delete_distribution(Id=dist_id, IfMatch=etag)

    def gone():
        try:
            cf.get_distribution(Id=dist_id)
            return "present"
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchDistribution":
                return "gone"
            raise

    _poll(gone, lambda s: s == "gone", budget_s=_wait_budget(ctx, 60.0, 90.0),
          what=f"distribution {dist_id} reading not found")


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for obj in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"], VersionId=obj["VersionId"])
    s3.delete_bucket(Bucket=bucket)


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """A Monetize rule on a CloudFront web ACL answers an unpaid matching viewer request with 402
    and x402 payment requirements priced at base price times multiplier, while a request that
    misses the rule is served the origin's bytes and one matching no rule meets the default Block.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/waf-ai-traffic-monetization-how-it-works.html
    """
    cf = ctx.client("cloudfront", region=_GLOBAL)
    waf = ctx.client("wafv2", region=_GLOBAL)
    s3 = ctx.client("s3")

    origin_key = secrets.token_hex(16)
    content = f"origin entry {secrets.token_hex(12)}\n"

    bucket = ctx.unique_name("sim2real-xsvc-mon-")[:63].lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_delete_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=_KEY, Body=content.encode(), ContentType="text/plain")

    oac_name = ctx.unique_name("sim2real-xsvc-mon-oac-")[:64]
    oac_id = cf.create_origin_access_control(OriginAccessControlConfig={
        "Name": oac_name, "Description": "sim2real origin signing",
        "SigningProtocol": "sigv4", "SigningBehavior": "always",
        "OriginAccessControlOriginType": "s3",
    })["OriginAccessControl"]["Id"]

    def _delete_oac(oid=oac_id) -> None:
        etag = cf.get_origin_access_control(Id=oid)["ETag"]
        cf.delete_origin_access_control(Id=oid, IfMatch=etag)

    ctx.on_cleanup(_teardown(_delete_oac, "NoSuchOriginAccessControl"))
    assert re.fullmatch(r"[A-Z0-9]{13,14}", oac_id), (
        f"CreateOriginAccessControl returned id {oac_id!r}, expected an upper-case alphanumeric id"
    )

    acl_name = ctx.unique_name("sim2real-xsvc-mon-acl-")[:128]
    monetization = {
        "CurrencyMode": "TEST",
        "CryptoConfig": {"PaymentNetworks": [{
            "Chain": "BASE_SEPOLIA", "WalletAddress": _WALLET,
            "Prices": [{"Amount": _BASE_PRICE, "Currency": "USDC"}],
        }]},
    }
    summary = waf.create_web_acl(
        Name=acl_name, Scope="CLOUDFRONT", DefaultAction={"Block": {}},
        Rules=_web_acl_rules(origin_key), MonetizationConfig=monetization,
        VisibilityConfig={"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
                          "MetricName": "monetized-acl"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    acl_id, acl_arn = summary["Id"], summary["ARN"]
    ctx.on_cleanup(lambda n=acl_name, i=acl_id: _delete_web_acl(ctx, waf, n, i))
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", acl_id), (
        f"CreateWebACL returned Id {acl_id!r}, expected a lower-case UUID"
    )
    assert acl_arn == f"arn:aws:wafv2:us-east-1:{ctx.account}:global/webacl/{acl_name}/{acl_id}", (
        f"CreateWebACL returned ARN {acl_arn!r} for a CLOUDFRONT web ACL named {acl_name!r}"
    )

    stored = waf.get_web_acl(Name=acl_name, Scope="CLOUDFRONT", Id=acl_id)["WebACL"]
    assert stored["MonetizationConfig"] == monetization, (
        f"GetWebACL returned MonetizationConfig {stored.get('MonetizationConfig')!r}"
    )
    stored_actions = {r["Name"]: r["Action"] for r in stored["Rules"]}
    assert stored_actions == {"charge-agents": {"Monetize": {"PriceMultiplier": _MULTIPLIER}},
                              "admit-key-holders": {"Allow": {}}}, (
        f"GetWebACL returned rule actions {stored_actions!r}"
    )

    created = cf.create_distribution_with_tags(DistributionConfigWithTags={
        "DistributionConfig": {
            "CallerReference": ctx.unique_name("sim2real-xsvc-mon-ref-"),
            "Comment": "sim2real monetized origin",
            "Enabled": True,
            "PriceClass": "PriceClass_100",
            "WebACLId": acl_arn,
            "Origins": {"Quantity": 1, "Items": [{
                "Id": "entries",
                "DomainName": f"{bucket}.s3.{ctx.region}.amazonaws.com",
                "S3OriginConfig": {"OriginAccessIdentity": ""},
                "OriginAccessControlId": oac_id,
            }]},
            "DefaultCacheBehavior": {
                "TargetOriginId": "entries",
                "ViewerProtocolPolicy": "https-only",
                "CachePolicyId": _NO_CACHE_POLICY,
                "AllowedMethods": {"Quantity": 2, "Items": ["GET", "HEAD"],
                                   "CachedMethods": {"Quantity": 2, "Items": ["GET", "HEAD"]}},
                "Compress": False,
            },
        },
        "Tags": {"Items": [{"Key": "sim2real", "Value": CHECK}]},
    })["Distribution"]
    dist_id, dist_arn, domain = created["Id"], created["ARN"], created["DomainName"]
    ctx.on_cleanup(lambda d=dist_id: _retire_distribution(ctx, cf, d))
    assert re.fullmatch(r"[A-Z0-9]{13,14}", dist_id), (
        f"CreateDistributionWithTags returned Id {dist_id!r}, expected 13-14 upper-case alphanumerics"
    )
    assert dist_arn == f"arn:aws:cloudfront::{ctx.account}:distribution/{dist_id}", (
        f"CreateDistributionWithTags returned ARN {dist_arn!r} for id {dist_id!r}"
    )
    label = domain.split(".")[0]
    assert label.isalnum() and label == label.lower() and "." in domain, (
        f"CreateDistributionWithTags returned DomainName {domain!r}"
    )

    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "DistributionReads",
            "Effect": "Allow",
            "Principal": {"Service": "cloudfront.amazonaws.com"},
            "Action": "s3:GetObject",
            "Resource": f"arn:aws:s3:::{bucket}/*",
            "Condition": {"StringEquals": {"AWS:SourceArn": dist_arn}},
        }],
    }))

    _poll(lambda: cf.get_distribution(Id=dist_id)["Distribution"]["Status"],
          lambda s: s == "Deployed", budget_s=_wait_budget(ctx, 120.0, 240.0),
          what=f"distribution {dist_id} reaching Deployed")
    attached = cf.get_distribution(Id=dist_id)["Distribution"]["DistributionConfig"]["WebACLId"]
    assert attached == acl_arn, f"the deployed distribution names web ACL {attached!r}"

    url = f"{ctx.endpoint_url(domain)}/{_KEY}"
    keyed = {"x-origin-key": origin_key}

    # The edge name and the ACL settle at every location only after Deployed; poll for the bytes.
    served = _poll(lambda: _viewer_get(url, keyed, ctx.http_verify), lambda r: _status(r) == 200,
                   budget_s=_wait_budget(ctx, 60.0, 180.0), what="a key-holding viewer reaching the origin")
    assert served.text == content, f"the origin answered {served.text!r}, expected the stored entry"

    charged = _poll(lambda: _viewer_get(url, {**keyed, "x-agent": "bot"}, ctx.http_verify),
                    lambda r: isinstance(r, requests.Response) and r.status_code != 200,
                    budget_s=_wait_budget(ctx, 30.0, 150.0), what="a matching viewer being charged")
    seen = _describe(charged)
    assert charged.status_code == 402, f"a matching unpaid request was answered {seen!r}"
    assert content not in charged.text, f"the 402 carried the origin's bytes: {seen!r}"
    header = seen["headers"].get("payment-required")
    assert header, f"the 402 carried no payment-required header: {seen!r}"
    requirements = _decode_requirements(header)
    detail = {"seen": seen, "requirements": requirements}
    accepts = requirements.get("accepts")
    assert isinstance(accepts, list) and len(accepts) == 1, (
        f"payment requirements list {accepts!r}, expected one network: {detail!r}"
    )
    offer = accepts[0]
    # USDC carries 6 decimals: 0.002 USDC x 3 is 6000 base units.
    assert offer.get("amount") == "6000", f"offer {offer!r}: {detail!r}"
    assert str(offer.get("payTo", "")).lower() == _WALLET.lower(), f"offer {offer!r}: {detail!r}"
    assert offer.get("network") == "eip155:84532", f"offer {offer!r}: {detail!r}"
    assert offer.get("scheme") == "exact", f"offer {offer!r}: {detail!r}"
    assert requirements.get("x402Version") == 2, f"requirements {detail!r}"
    assert requirements.get("error") == "PAYMENT-SIGNATURE header is required", f"{detail!r}"
    assert requirements.get("resource", {}).get("url") == url, f"requirements {detail!r}"
    # The USDC token contract on Base Sepolia, which a TEST-mode BASE_SEPOLIA price is paid in.
    assert offer.get("asset") == "0x036CbD53842c5426634e7929541eC2318f3dCF7e", f"{detail!r}"
    assert offer.get("maxTimeoutSeconds") == 300, f"offer {offer!r}: {detail!r}"
    assert offer.get("extra") == {"name": "USDC", "version": "2"}, f"offer {offer!r}: {detail!r}"
    assert seen["headers"].get("content-type") == "application/json", f"402 {seen!r}"
    body = charged.json()
    assert (body.get("error"), body.get("protocol")) == ("payment_required", "x402"), (
        f"the 402 body named {body.get('error')!r} / {body.get('protocol')!r}: {seen!r}"
    )

    blocked = _viewer_get(url, {}, ctx.http_verify)
    assert _status(blocked) == 403, (
        f"a request matching no rule was answered {_status(blocked)!r}, expected the default Block's 403"
    )
    assert blocked.headers.get("content-type") == "text/html", (
        f"the default Block answered with {_describe(blocked)!r}"
    )
    assert "payment-required" not in {k.lower() for k in blocked.headers}, (
        f"the default Block carried payment requirements: {_describe(blocked)!r}"
    )

    again = _viewer_get(url, keyed, ctx.http_verify)
    assert _status(again) == 200 and again.text == content, (
        f"after the 402 a key-holding viewer got {_status(again)!r}, expected the stored entry"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
