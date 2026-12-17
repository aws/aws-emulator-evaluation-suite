"""cloudfront-web-acl-body-inspection-limit-follows-the-cloudfront-association-entry."""
from __future__ import annotations

import re
import time
import uuid

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloudfront-web-acl-body-inspection-limit-follows-the-cloudfront-association-entry"
GROUP = "body-inspection"
SERVICES = ["cloudfront", "wafv2"]

# CLOUDFRONT-scope WAF resources and the CloudFront control plane are served only from us-east-1.
_EDGE_REGION = "us-east-1"
_MARKER = b"inspect-this-body-marker"
_BLOCK_STATUS = 406
_VERDICT_HEADER = "body-verdict"
_TOKEN_HEADER = "x-run-token"
_RULE_NAME = "body-marker-block"
_KB = 1024
_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_DEPLOY_S = 1500
_PROPAGATE_S = 900


def _body(total: int, marker_at: int | None) -> bytes:
    """``total`` bytes of filler, with the marker starting at byte ``marker_at`` when given."""
    if marker_at is None:
        return b"a" * total
    tail = total - marker_at - len(_MARKER)
    assert tail >= 0, f"marker at {marker_at} does not fit a {total}-byte body"
    return b"a" * marker_at + _MARKER + b"a" * tail


def _bounded(ctx, want_s: float, floor_s: float = 30.0) -> float:
    left = ctx.time_left()
    if left is None:
        return want_s
    return max(floor_s, min(want_s, left - 60.0))


def _poll(ctx, read, done, *, budget_s: float, what: str):
    deadline = time.monotonic() + _bounded(ctx, budget_s)
    last = None
    pause = 2.0
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen in time; last read {last!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


class _Answer:
    """What the edge answered one POST: its status and whether the marker rule's header came back."""

    def __init__(self, status: int, verdict: str | None):
        self.status = status
        self.verdict = verdict

    def __repr__(self) -> str:
        return f"<HTTP {self.status} verdict={self.verdict!r}>"


def _post(ctx, url: str, token: str, body: bytes):
    try:
        resp = requests.post(
            url, data=body, timeout=30, verify=ctx.http_verify,
            headers={_TOKEN_HEADER: token, "Content-Type": "text/plain"},
        )
    except requests.RequestException as exc:
        return exc
    return _Answer(resp.status_code, resp.headers.get(_VERDICT_HEADER))


def _blocked(answer) -> bool:
    return isinstance(answer, _Answer) and answer.status == _BLOCK_STATUS


def _rules(token: str) -> list[dict]:
    marker_rule = {
        "Name": _RULE_NAME,
        "Priority": 0,
        "Statement": {"ByteMatchStatement": {
            "SearchString": _MARKER,
            "FieldToMatch": {"Body": {"OversizeHandling": "CONTINUE"}},
            "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
            "PositionalConstraint": "CONTAINS",
        }},
        "Action": {"Block": {"CustomResponse": {
            "ResponseCode": _BLOCK_STATUS,
            "ResponseHeaders": [{"Name": _VERDICT_HEADER, "Value": "marker"}],
        }}},
        "VisibilityConfig": {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
                             "MetricName": _RULE_NAME},
    }
    token_rule = {
        "Name": "run-token-allow",
        "Priority": 1,
        "Statement": {"ByteMatchStatement": {
            "SearchString": token.encode(),
            "FieldToMatch": {"SingleHeader": {"Name": _TOKEN_HEADER}},
            "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
            "PositionalConstraint": "EXACTLY",
        }},
        "Action": {"Allow": {}},
        "VisibilityConfig": {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
                             "MetricName": "run-token-allow"},
    }
    return [marker_rule, token_rule]


def _acl_visibility(name: str) -> dict:
    return {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False, "MetricName": name}


def _refused_create(ctx, waf, args: dict) -> tuple[str, str]:
    """``(code, message)`` of a CreateWebACL expected to fail; an acceptance is cleaned up and raises."""
    try:
        made = waf.create_web_acl(**args)["Summary"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctx.on_cleanup(lambda: _delete_web_acl(waf, made["Name"], made["Id"]))
    raise AssertionError(f"CreateWebACL was expected to be refused but created {made['Name']!r}")


def _acl_names(waf) -> set[str]:
    names: set[str] = set()
    marker = None
    for _ in range(50):
        page = waf.list_web_acls(Scope="CLOUDFRONT", Limit=100,
                                 **({"NextMarker": marker} if marker else {}))
        names.update(a["Name"] for a in page["WebACLs"])
        marker = page.get("NextMarker")
        if not marker:
            return names
    raise AssertionError("ListWebACLs kept returning a NextMarker after 50 pages")


def _delete_web_acl(waf, name: str, acl_id: str) -> None:
    """Delete the web ACL, waiting out the association a just-deleted distribution leaves."""
    for attempt in range(10):
        try:
            token = waf.get_web_acl(Name=name, Scope="CLOUDFRONT", Id=acl_id)["LockToken"]
            waf.delete_web_acl(Name=name, Scope="CLOUDFRONT", Id=acl_id, LockToken=token)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "WAFNonexistentItemException":
                return
            if code != "WAFAssociatedItemException" or attempt == 9:
                raise
        time.sleep(min(2.0 * 2 ** attempt, 60.0))


def _retire_distribution(ctx, cf, dist_id: str) -> None:
    """Disable and detach, wait for Deployed, delete, then read it until it is gone."""
    try:
        got = cf.get_distribution_config(Id=dist_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchDistribution":
            return
        raise
    cfg = got["DistributionConfig"]
    if cfg["Enabled"] or cfg.get("WebACLId"):
        cfg["Enabled"] = False
        cfg["WebACLId"] = ""
        cf.update_distribution(Id=dist_id, IfMatch=got["ETag"], DistributionConfig=cfg)
    final = _poll(ctx, lambda: cf.get_distribution(Id=dist_id),
                  lambda d: d["Distribution"]["Status"] == "Deployed",
                  budget_s=_DEPLOY_S, what=f"disabled distribution {dist_id} reaching Deployed")
    cf.delete_distribution(Id=dist_id, IfMatch=final["ETag"])

    def gone() -> bool:
        try:
            cf.get_distribution(Id=dist_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchDistribution":
                return True
            raise
        return False

    _poll(ctx, gone, bool, budget_s=600, what=f"distribution {dist_id} reading not found")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "plane:control", "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """A CLOUDFRONT-scope web ACL refuses an API_GATEWAY body limit; at the 16 KB default a Body
    CONTAINS block rule misses a marker 40 KB in, and with CLOUDFRONT at KB_64 it blocks it.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/web-acl-setting-body-inspection-limit.html
    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/waf-oversize-request-components.html
    Reference: https://docs.aws.amazon.com/waf/latest/APIReference/API_AssociationConfig.html
    """
    cf = ctx.client("cloudfront", region=_EDGE_REGION)
    waf = ctx.client("wafv2", region=_EDGE_REGION)
    s3 = ctx.client("s3")
    token = uuid.uuid4().hex

    bucket = ctx.unique_name("sim2real-xsvc-bodylim-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    oac_name = ctx.unique_name("sim2real-xsvc-bodylim-")
    oac_id = cf.create_origin_access_control(OriginAccessControlConfig={
        "Name": oac_name, "OriginAccessControlOriginType": "s3",
        "SigningBehavior": "always", "SigningProtocol": "sigv4",
    })["OriginAccessControl"]["Id"]
    ctx.on_cleanup(_teardown(
        lambda: cf.delete_origin_access_control(
            Id=oac_id, IfMatch=cf.get_origin_access_control(Id=oac_id)["ETag"]),
        "NoSuchOriginAccessControl"))

    acl_name = ctx.unique_name("sim2real-xsvc-bodylim-")
    acl_args = {
        "Name": acl_name, "Scope": "CLOUDFRONT", "DefaultAction": {"Block": {}},
        "Rules": _rules(token), "VisibilityConfig": _acl_visibility(acl_name),
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }
    # A CLOUDFRONT-scope web ACL refuses a RequestBody entry for a regional resource type.
    gateway_only = {"RequestBody": {"API_GATEWAY": {"DefaultSizeInspectionLimit": "KB_64"}}}
    code, message = _refused_create(ctx, waf, {**acl_args, "AssociationConfig": gateway_only})
    assert code == "WAFInvalidParameterException", (
        f"CreateWebACL with only an API_GATEWAY body limit answered {code!r}: {message!r}")
    # The reason sentence is free text; the field and the echoed Scope are what the refusal names.
    assert message.startswith("Error reason: ") and message.endswith(
        ", field: SCOPE_VALUE, parameter: CLOUDFRONT"), (
        f"CreateWebACL with only an API_GATEWAY body limit named another field: {message!r}")
    assert acl_name not in _acl_names(waf), (
        f"the refused CreateWebACL left a web ACL named {acl_name!r}")

    # The same create without that entry succeeds, so CloudFront keeps its 16 KB default.
    summary = waf.create_web_acl(**acl_args)["Summary"]
    acl_id, acl_arn = summary["Id"], summary["ARN"]
    ctx.on_cleanup(lambda: _delete_web_acl(waf, acl_name, acl_id))
    assert _ID.fullmatch(acl_id), f"CreateWebACL returned an Id of an unexpected shape: {acl_id!r}"
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:wafv2:{_EDGE_REGION}:{ctx.account}:global/webacl/"
        rf"{re.escape(acl_name)}/{re.escape(acl_id)}", acl_arn,
    ), f"CreateWebACL returned an ARN of an unexpected shape: {acl_arn!r}"
    stored = waf.get_web_acl(Name=acl_name, Scope="CLOUDFRONT", Id=acl_id)
    assert "AssociationConfig" not in stored["WebACL"], (
        f"a web ACL created without AssociationConfig reads back "
        f"{stored['WebACL'].get('AssociationConfig')!r}")

    origin_id = "private-bucket"
    dist = cf.create_distribution_with_tags(DistributionConfigWithTags={
        "DistributionConfig": {
            "CallerReference": ctx.unique_name("sim2real-xsvc-bodylim-"),
            "Comment": "body inspection limit",
            "Enabled": True,
            "PriceClass": "PriceClass_100",
            "WebACLId": acl_arn,
            "Origins": {"Quantity": 1, "Items": [{
                "Id": origin_id,
                "DomainName": f"{bucket}.s3.{ctx.region}.amazonaws.com",
                "OriginAccessControlId": oac_id,
                "S3OriginConfig": {"OriginAccessIdentity": ""},
            }]},
            "DefaultCacheBehavior": {
                "TargetOriginId": origin_id,
                "ViewerProtocolPolicy": "https-only",
                "AllowedMethods": {
                    "Quantity": 7,
                    "Items": ["GET", "HEAD", "OPTIONS", "PUT", "POST", "PATCH", "DELETE"],
                    "CachedMethods": {"Quantity": 2, "Items": ["GET", "HEAD"]},
                },
                "ForwardedValues": {"QueryString": False, "Cookies": {"Forward": "none"}},
                "MinTTL": 0,
            },
        },
        "Tags": {"Items": [{"Key": "sim2real", "Value": CHECK}]},
    })["Distribution"]
    dist_id = dist["Id"]
    ctx.on_cleanup(lambda: _retire_distribution(ctx, cf, dist_id))
    assert dist["ARN"].endswith(f":distribution/{dist_id}"), (
        f"CreateDistribution returned an ARN of an unexpected shape: {dist['ARN']!r}")
    _poll(ctx, lambda: cf.get_distribution(Id=dist_id)["Distribution"]["Status"],
          lambda s: s == "Deployed", budget_s=_DEPLOY_S, what="the distribution reaching Deployed")

    url = ctx.endpoint_url(f"{dist['DomainName']}/inspect")
    total = 80 * _KB
    near = _body(total, 100)
    at_40kb = _body(total, 40 * _KB)
    past_64kb = _body(total, 64 * _KB)
    clean = _body(total, None)

    first = _poll(ctx, lambda: _post(ctx, url, token, near), _blocked, budget_s=_PROPAGATE_S,
                  what="a marker 100 bytes into the body being blocked at the edge")
    assert first.verdict == "marker", (
        f"the block of an early marker lacks the rule's custom header: {first!r}")

    passed = _post(ctx, url, token, clean)
    assert isinstance(passed, _Answer) and not _blocked(passed) and passed.verdict is None, (
        f"a marker-free body did not get past the web ACL: {passed!r}")

    # With no AssociationConfig CloudFront forwards 16 KB: the marker 40 KB in is not seen.
    for _ in range(3):
        unseen = _post(ctx, url, token, at_40kb)
        assert isinstance(unseen, _Answer) and unseen.status == passed.status, (
            f"at the 16 KB default, a marker 40 KB in answered {unseen!r}; a marker-free "
            f"body answered {passed!r}")
        assert unseen.verdict is None, f"the 40 KB marker was matched at 16 KB: {unseen!r}"

    cloudfront_64 = {"RequestBody": {"CLOUDFRONT": {"DefaultSizeInspectionLimit": "KB_64"}}}
    lock = waf.get_web_acl(Name=acl_name, Scope="CLOUDFRONT", Id=acl_id)["LockToken"]
    waf.update_web_acl(
        Name=acl_name, Scope="CLOUDFRONT", Id=acl_id, LockToken=lock,
        DefaultAction={"Block": {}}, Rules=_rules(token),
        VisibilityConfig=_acl_visibility(acl_name), AssociationConfig=cloudfront_64,
    )
    stored = waf.get_web_acl(Name=acl_name, Scope="CLOUDFRONT", Id=acl_id)
    assert stored["WebACL"].get("AssociationConfig") == cloudfront_64, (
        f"GetWebACL returned AssociationConfig {stored['WebACL'].get('AssociationConfig')!r} "
        f"after the update, expected {cloudfront_64!r}")

    seen = _poll(ctx, lambda: _post(ctx, url, token, at_40kb), _blocked, budget_s=_PROPAGATE_S,
                 what="the 40 KB marker being blocked once CLOUDFRONT is set to KB_64")
    assert seen.verdict == "marker", f"the 40 KB marker's block lacks the rule's header: {seen!r}"

    # The raised limit still ends at 64 KB: a marker starting at byte 65536 is not inspected.
    for _ in range(3):
        beyond = _post(ctx, url, token, past_64kb)
        assert isinstance(beyond, _Answer) and beyond.status == passed.status, (
            f"at KB_64, a marker starting at byte {64 * _KB} answered {beyond!r}; a marker-free "
            f"body answered {passed!r}")
        assert beyond.verdict is None, f"a marker past 64 KB was matched: {beyond!r}"

    again = _post(ctx, url, token, clean)
    assert isinstance(again, _Answer) and again.status == passed.status, (
        f"a marker-free body answered {again!r} after the update, {passed!r} before it")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
