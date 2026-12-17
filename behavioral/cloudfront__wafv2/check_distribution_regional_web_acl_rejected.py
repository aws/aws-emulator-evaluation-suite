"""distribution-regional-web-acl-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "distribution-regional-web-acl-rejected"
GROUP = "web-acl-association"
SERVICES = ["cloudfront", "wafv2"]

# A CLOUDFRONT-scope web ACL is managed only through the US East (N. Virginia) endpoint.
WAF_REGION = "us-east-1"

# AWS managed cache policy "CachingDisabled" (a public, account-independent id).
CACHING_DISABLED_POLICY = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"

_TAG_VALUE = "distribution-regional-web-acl-rejected"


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


def _refusal(call):
    """(HTTP status, code, message) of the refusal ``call`` raises; a success raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was expected to be refused, but it was accepted: {answer!r}")


def _web_acl(ctx, waf, scope: str, account: str, region_part: str):
    """Create an allow-all web ACL in ``scope``; return (name, id, ARN) after its cleanup."""
    name = ctx.unique_name("sim2real-acl-scope-")
    metric = ctx.unique_name("sim2realscope")
    summary = waf.create_web_acl(
        Name=name, Scope=scope, DefaultAction={"Allow": {}}, Rules=[],
        VisibilityConfig={"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
                          "MetricName": metric},
        Tags=[{"Key": "sim2real", "Value": _TAG_VALUE}],
    )["Summary"]

    def drop() -> None:
        try:
            lock = waf.get_web_acl(Name=name, Scope=scope, Id=summary["Id"])["LockToken"]
            waf.delete_web_acl(Name=name, Scope=scope, Id=summary["Id"], LockToken=lock)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "WAFNonexistentItemException":
                raise

    ctx.on_cleanup(drop)
    expected = rf"arn:aws:wafv2:{region_part}:{account}:{{}}/webacl/{re.escape(name)}/{summary['Id']}"
    return name, summary["Id"], summary["ARN"], expected


def _ids_with_comment(cf, comment: str) -> list:
    """Ids of every distribution whose Comment is ``comment``, across all pages."""
    ids, marker = [], ""
    while True:
        page = cf.list_distributions(Marker=marker, MaxItems="100")["DistributionList"]
        ids += [item["Id"] for item in page.get("Items", []) if item.get("Comment") == comment]
        if not page.get("IsTruncated"):
            return ids
        marker = page["NextMarker"]


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """CreateDistribution naming a REGIONAL-scope web ACL is refused and creates no distribution,
    while the identical disabled distribution naming a CLOUDFRONT-scope web ACL is accepted.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/cloudfront-features.html
    """
    cf = ctx.client("cloudfront")
    s3 = ctx.client("s3")
    regional = ctx.client("wafv2")
    global_waf = ctx.client("wafv2", region=WAF_REGION)
    account = ctx.client("sts").get_caller_identity()["Account"]
    assert re.fullmatch(r"\d{12}", account), f"caller account must be 12 digits, got {account!r}"

    bucket = ctx.unique_name("sim2real-acl-scope-origin-")
    create_args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_ignore_absent(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": _TAG_VALUE}]})

    _, _, regional_arn, regional_shape = _web_acl(ctx, regional, "REGIONAL", account, ctx.region)
    assert re.fullmatch(regional_shape.format("regional"), regional_arn), (
        f"unexpected REGIONAL web ACL ARN {regional_arn!r}"
    )
    _, _, global_arn, global_shape = _web_acl(ctx, global_waf, "CLOUDFRONT", account, WAF_REGION)
    assert re.fullmatch(global_shape.format("global"), global_arn), (
        f"unexpected CLOUDFRONT web ACL ARN {global_arn!r}"
    )

    comment = ctx.unique_name("sim2real acl scope ")

    def create(acl_arn: str) -> dict:
        made = cf.create_distribution(DistributionConfig={
            "CallerReference": ctx.unique_name("sim2real-acl-scope-ref-"),
            "Comment": comment,
            "Enabled": False,
            "WebACLId": acl_arn,
            "Origins": {"Quantity": 1, "Items": [{
                "Id": "own-bucket",
                "DomainName": f"{bucket}.s3.{ctx.region}.amazonaws.com",
                "S3OriginConfig": {"OriginAccessIdentity": ""},
            }]},
            "DefaultCacheBehavior": {
                "TargetOriginId": "own-bucket",
                "ViewerProtocolPolicy": "https-only",
                "CachePolicyId": CACHING_DISABLED_POLICY,
            },
        })["Distribution"]
        ctx.on_cleanup(lambda dist_id=made["Id"]: _retire_distribution(ctx, cf, dist_id))
        return made

    refused = _refusal(lambda: create(regional_arn))
    assert refused[:2] == (400, "InvalidWebACLId"), (
        f"a REGIONAL web ACL on a distribution must be refused with 400 InvalidWebACLId, got {refused!r}"
    )
    # The message echoes the refused ARN: its static text is exact, the ARN graded by shape and by
    # the web ACL id CreateWebACL returned.
    prefix = "Only global scoped ARNs are supported "
    message = refused[2] or ""
    regional_id = regional_arn.rsplit("/", 1)[1]
    assert message.startswith(prefix) and message.endswith(f"/{regional_id}") and re.fullmatch(
        r"arn:aws:wafv2:[a-z0-9-]+:\d{12}:regional/webacl/[A-Za-z0-9_-]+/[0-9a-f-]{36}",
        message[len(prefix):],
    ), f"the refusal message must read {prefix!r} and then the REGIONAL ARN, got {message!r}"
    assert _ids_with_comment(cf, comment) == [], "a refused CreateDistribution left a distribution"

    accepted = create(global_arn)
    assert re.fullmatch(r"E[A-Z0-9]{8,}", accepted["Id"]), f"unexpected distribution id {accepted['Id']!r}"
    stored = cf.get_distribution_config(Id=accepted["Id"])["DistributionConfig"]
    assert (stored["WebACLId"], stored["Enabled"]) == (global_arn, False), (
        f"the accepted distribution reads back as {(stored['WebACLId'], stored['Enabled'])!r}"
    )
    listed = _wait(lambda: _ids_with_comment(cf, comment), lambda ids: ids != [],
                   "the control distribution in ListDistributions", _budget(ctx, 120.0))
    assert listed == [accepted["Id"]], (
        f"only the control distribution may carry the run's comment; listed {len(listed)} id(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
