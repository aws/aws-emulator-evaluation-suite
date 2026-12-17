"""known-bad-inputs-rule-group-passes-plain-get-to-default-action."""
from __future__ import annotations

import datetime
import json
import re
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "known-bad-inputs-rule-group-passes-plain-get-to-default-action"
GROUP = "web-acl-managed-rules"
SERVICES = ["cloudfront", "wafv2"]

# A CLOUDFRONT-scope web ACL is managed only through the US East (N. Virginia) endpoint.
WAF_REGION = "us-east-1"

# AWS managed cache policy "CachingDisabled" (a public, account-independent id).
CACHING_DISABLED_POLICY = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"

_RULE_GROUP = "AWSManagedRulesKnownBadInputsRuleSet"
_PATH_RULE = "ExploitablePaths_URIPATH"
_BLOCKED_BODY = "request refused by the web ACL"
_TAG_VALUE = "known-bad-inputs-rule-group-passes-plain-get-to-default-action"


def _budget(ctx, cap_s: float) -> float:
    """A wait bound that fits the time the runner still allows, with a floor."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(30.0, min(cap_s, left - 20.0))


def _wait(read, done, what: str, budget_s: float, pause_s: float = 2.0):
    """Read until ``done(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause_s)


def _ignore_absent(call, *absent_codes: str):
    """A cleanup running ``call``; only the resource's own not-found codes count as gone."""

    def undo() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in absent_codes:
                return
            raise

    return undo


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _retire_distribution(ctx, cf, dist_id: str) -> None:
    """Disable, wait until Deployed, delete, and read the distribution back as gone."""
    try:
        got = cf.get_distribution_config(Id=dist_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchDistribution":
            return
        raise
    config, etag = got["DistributionConfig"], got["ETag"]
    if config["Enabled"]:
        config["Enabled"] = False
        etag = cf.update_distribution(Id=dist_id, IfMatch=etag, DistributionConfig=config)["ETag"]

    def status():
        answer = cf.get_distribution(Id=dist_id)
        return answer["Distribution"]["Status"], answer["ETag"]

    _, etag = _wait(status, lambda s: s[0] == "Deployed", f"distribution {dist_id} Deployed",
                    _budget(ctx, 1500.0))
    cf.delete_distribution(Id=dist_id, IfMatch=etag)

    def gone():
        try:
            cf.get_distribution(Id=dist_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchDistribution":
                return True
            raise
        return False

    _wait(gone, bool, f"distribution {dist_id} deleted", _budget(ctx, 300.0))


def _delete_web_acl(waf, name: str, acl_id: str) -> None:
    lock = waf.get_web_acl(Name=name, Scope="CLOUDFRONT", Id=acl_id)["LockToken"]
    waf.delete_web_acl(Name=name, Scope="CLOUDFRONT", Id=acl_id, LockToken=lock)


def _delete_oac(cf, oac_id: str) -> None:
    etag = cf.get_origin_access_control(Id=oac_id)["ETag"]
    cf.delete_origin_access_control(Id=oac_id, IfMatch=etag)


def _visibility(metric: str) -> dict:
    return {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": metric}


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:e2e",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A plain HTTPS GET through a distribution whose web ACL runs the known-bad-inputs managed rule
    group returns the S3 object; it is sampled as ALLOW under the web ACL's default action, not under
    the rule group's metric, where a twin GET of an exploitable path is sampled as BLOCK.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/aws-managed-rule-groups-baseline.html
    """
    cf = ctx.client("cloudfront")
    s3 = ctx.client("s3")
    waf = ctx.client("wafv2", region=WAF_REGION)
    account = ctx.client("sts").get_caller_identity()["Account"]
    assert re.fullmatch(r"\d{12}", account), f"caller account must be 12 digits, got {account!r}"

    bucket = ctx.unique_name("sim2real-waf-origin-")
    create_args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_ignore_absent(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": _TAG_VALUE}]})
    key = f"{ctx.unique_name('page-')}/hello.txt"
    body = ctx.unique_name("served through the web ACL ")
    s3.put_object(Bucket=bucket, Key=key, Body=body.encode(), ContentType="text/plain")

    oac_name = ctx.unique_name("sim2real-waf-oac-")
    oac = cf.create_origin_access_control(OriginAccessControlConfig={
        "Name": oac_name,
        "Description": "sim2real signed reads of the check's own bucket",
        "SigningProtocol": "sigv4",
        "SigningBehavior": "always",
        "OriginAccessControlOriginType": "s3",
    })["OriginAccessControl"]
    ctx.on_cleanup(_ignore_absent(lambda: _delete_oac(cf, oac["Id"]), "NoSuchOriginAccessControl"))
    assert re.fullmatch(r"E[A-Z0-9]{8,}", oac["Id"]), f"unexpected origin access control id {oac['Id']!r}"

    acl_name = ctx.unique_name("sim2real-waf-acl-")
    rule_metric = ctx.unique_name("sim2realbadinputs")
    acl_metric = ctx.unique_name("sim2realacl")
    summary = waf.create_web_acl(
        Name=acl_name,
        Scope="CLOUDFRONT",
        DefaultAction={"Allow": {}},
        Rules=[{
            "Name": "known-bad-inputs",
            "Priority": 0,
            "Statement": {"ManagedRuleGroupStatement": {
                "VendorName": "AWS",
                "Name": _RULE_GROUP,
                # Only the response body of the path rule's block is the check's own text.
                "RuleActionOverrides": [{"Name": _PATH_RULE, "ActionToUse": {"Block": {
                    "CustomResponse": {"ResponseCode": 403, "CustomResponseBodyKey": "refused"},
                }}}],
            }},
            "OverrideAction": {"None": {}},
            "VisibilityConfig": _visibility(rule_metric),
        }],
        VisibilityConfig=_visibility(acl_metric),
        CustomResponseBodies={"refused": {"ContentType": "TEXT_PLAIN", "Content": _BLOCKED_BODY}},
        Tags=[{"Key": "sim2real", "Value": _TAG_VALUE}],
    )["Summary"]
    ctx.on_cleanup(_ignore_absent(lambda: _delete_web_acl(waf, acl_name, summary["Id"]),
                                  "WAFNonexistentItemException"))
    acl_arn = summary["ARN"]
    assert re.fullmatch(
        rf"arn:aws:wafv2:{WAF_REGION}:{account}:global/webacl/{re.escape(acl_name)}/{summary['Id']}",
        acl_arn,
    ), f"unexpected web ACL ARN {acl_arn!r}"

    created = cf.create_distribution(DistributionConfig={
        "CallerReference": ctx.unique_name("sim2real-waf-ref-"),
        "Comment": ctx.unique_name("sim2real waf known bad inputs "),
        "Enabled": True,
        "WebACLId": acl_arn,
        "Origins": {"Quantity": 1, "Items": [{
            "Id": "own-bucket",
            "DomainName": f"{bucket}.s3.{ctx.region}.amazonaws.com",
            "S3OriginConfig": {"OriginAccessIdentity": ""},
            "OriginAccessControlId": oac["Id"],
        }]},
        "DefaultCacheBehavior": {
            "TargetOriginId": "own-bucket",
            "ViewerProtocolPolicy": "https-only",
            "CachePolicyId": CACHING_DISABLED_POLICY,
        },
    })["Distribution"]
    dist_id = created["Id"]
    ctx.on_cleanup(lambda: _retire_distribution(ctx, cf, dist_id))
    assert created["ARN"] == f"arn:aws:cloudfront::{account}:distribution/{dist_id}", (
        f"unexpected distribution ARN {created['ARN']!r}"
    )
    domain = created["DomainName"]
    assert domain and not re.search(r"[/:\s]", domain), (
        f"DomainName must be a bare host, got {domain!r}"
    )
    stored_acl = cf.get_distribution_config(Id=dist_id)["DistributionConfig"]["WebACLId"]
    assert stored_acl == acl_arn, f"the distribution must keep its web ACL, read back {stored_acl!r}"

    # Only this distribution may read the bucket, through its origin access control.
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "cloudfront.amazonaws.com"},
            "Action": "s3:GetObject",
            "Resource": f"arn:aws:s3:::{bucket}/*",
            "Condition": {"StringEquals": {"AWS:SourceArn": created["ARN"]}},
        }],
    }))

    _wait(lambda: cf.get_distribution(Id=dist_id)["Distribution"]["Status"],
          lambda s: s == "Deployed", f"distribution {dist_id} Deployed", _budget(ctx, 1200.0))

    url = f"{ctx.endpoint_url(domain)}/{key}"
    started = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    def fetch():
        try:
            return requests.get(url, timeout=20, verify=ctx.http_verify)
        except requests.ConnectionError as exc:  # the new name may not resolve everywhere yet
            return exc

    answer = _wait(fetch, lambda r: isinstance(r, requests.Response) and r.status_code == 200,
                   f"HTTP 200 from {url}", _budget(ctx, 300.0), pause_s=2.0)
    assert answer.text == body, f"the edge must serve the object's bytes, got {answer.text[:200]!r}"
    assert answer.headers.get("Content-Type") == "text/plain", (
        f"the object's content type must pass through, got {answer.headers.get('Content-Type')!r}"
    )

    # Twin control: a path the group's path rule matches is blocked at the edge with the ACL's body.
    blocked_path = f"/{key.split('/')[0]}/WEB-INF/web.xml"
    refused = requests.get(f"{ctx.endpoint_url(domain)}{blocked_path}", timeout=20,
                           verify=ctx.http_verify)
    assert (refused.status_code, refused.text) == (403, _BLOCKED_BODY), (
        f"a GET of {blocked_path} must be blocked with 403 and the custom body, "
        f"got {refused.status_code} {refused.text[:200]!r}"
    )

    path = f"/{key}"

    def samples(metric: str, uri: str) -> list:
        now = datetime.datetime.now(datetime.timezone.utc)
        found = waf.get_sampled_requests(
            WebAclArn=acl_arn, RuleMetricName=metric, Scope="CLOUDFRONT",
            TimeWindow={"StartTime": started, "EndTime": now}, MaxItems=500,
        )["SampledRequests"]
        return [s for s in found if s["Request"]["URI"] == uri]

    # No rule in the group matches a plain GET, so AWS samples it under the web ACL's own
    # metric (the default action) and never under the rule group's metric.
    seen = _wait(lambda: samples(acl_metric, path), bool, f"a default-action sample for {path}",
                 _budget(ctx, 600.0), pause_s=2.0)
    sample = seen[0]
    host = [h["Value"] for h in sample["Request"]["Headers"] if h["Name"].lower() == "host"]
    got = (sample["Action"], sample["Request"]["Method"], host, sample.get("RuleNameWithinRuleGroup"))
    assert got == ("ALLOW", "GET", [domain], None), (
        f"the default-action sample reads {got!r}, full {sample!r}"
    )

    # The rule group's metric does sample what its rules match: the twin, sent after the plain GET.
    matched = _wait(lambda: samples(rule_metric, blocked_path), bool,
                    f"a rule-group sample for {blocked_path}", _budget(ctx, 600.0), pause_s=2.0)
    got = (matched[0]["Action"], matched[0].get("RuleNameWithinRuleGroup"))
    assert got == ("BLOCK", f"AWS#{_RULE_GROUP}#{_PATH_RULE}"), (
        f"the rule-group sample of the twin reads {got!r}, full {matched[0]!r}"
    )
    in_group = samples(rule_metric, path)
    assert in_group == [], f"the rule group's metric sampled the unmatched request: {in_group!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
