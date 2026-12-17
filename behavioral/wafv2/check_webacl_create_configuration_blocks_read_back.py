"""webacl-create-configuration-blocks-read-back."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "webacl-create-configuration-blocks-read-back"
GROUP = "webacl-config"
SERVICES = ["wafv2"]

SCOPE = "REGIONAL"
GONE = "WAFNonexistentItemException"
DESCRIPTION = "edge filter for the storefront"
BODIES = {
    "denied-json": {"ContentType": "APPLICATION_JSON", "Content": '{"error":"region not served"}'},
    "denied-text": {"ContentType": "TEXT_PLAIN", "Content": "region not served"},
}
BLOCK_ACTION = {
    "Block": {
        "CustomResponse": {
            "ResponseCode": 451,
            "CustomResponseBodyKey": "denied-json",
            "ResponseHeaders": [{"Name": "retry-region", "Value": "eu"}],
        }
    }
}
ALLOW_DEFAULT = {
    "Allow": {
        "CustomRequestHandling": {"InsertHeaders": [{"Name": "screened", "Value": "yes"}]}
    }
}
CAPTCHA = {"ImmunityTimeProperty": {"ImmunityTime": 600}}
CHALLENGE = {"ImmunityTimeProperty": {"ImmunityTime": 900}}
TOKEN_DOMAINS = ["example.com", "example.org"]
ASSOCIATION = {"RequestBody": {"API_GATEWAY": {"DefaultSizeInspectionLimit": "KB_32"}}}
GEO_RULE_WCU = 1


def _visibility(metric):
    return {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
            "MetricName": metric}


def _drop_web_acl(waf, name, acl_id):
    try:
        token = waf.get_web_acl(Name=name, Scope=SCOPE, Id=acl_id)["LockToken"]
        waf.delete_web_acl(Name=name, Scope=SCOPE, Id=acl_id, LockToken=token)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != GONE:
            raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetWebACL returns every configuration block CreateWebACL set (custom bodies and responses,
    inserted headers, CAPTCHA and challenge immunity, token domains, body size, the geo statement
    and both visibility configs) and the geo rule's WCU.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-type-geo-match.html
    """
    waf = ctx.client("wafv2")
    name = ctx.unique_name("sim2real-aclcfg-")
    rule = {
        "Name": "geo-gate", "Priority": 3, "Action": BLOCK_ACTION,
        "Statement": {"GeoMatchStatement": {"CountryCodes": ["AQ"]}},
        "VisibilityConfig": _visibility("geogate"),
    }
    summary = waf.create_web_acl(
        Name=name, Scope=SCOPE, Description=DESCRIPTION, DefaultAction=ALLOW_DEFAULT,
        Rules=[rule], VisibilityConfig=_visibility("aclcfg"), CustomResponseBodies=BODIES,
        CaptchaConfig=CAPTCHA, ChallengeConfig=CHALLENGE, TokenDomains=TOKEN_DOMAINS,
        AssociationConfig=ASSOCIATION, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    ctx.on_cleanup(lambda aid=summary["Id"]: _drop_web_acl(waf, name, aid))
    assert re.fullmatch(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", summary["Id"]), (
        f"CreateWebACL returned Id {summary['Id']!r}"
    )
    assert re.fullmatch(
        rf"arn:[^:]+:wafv2:{re.escape(ctx.region)}:{ctx.account}:regional/webacl/"
        rf"{re.escape(name)}/{summary['Id']}", summary["ARN"]), (
        f"CreateWebACL ARN {summary['ARN']!r} does not name the region, account, name and Id"
    )

    acl = waf.get_web_acl(Name=name, Scope=SCOPE, Id=summary["Id"])["WebACL"]
    assert acl["ARN"] == summary["ARN"], "GetWebACL names a different ARN than CreateWebACL"
    assert acl["Description"] == DESCRIPTION, f"Description read back {acl.get('Description')!r}"
    assert acl["DefaultAction"] == ALLOW_DEFAULT, f"DefaultAction {acl['DefaultAction']!r}"
    assert acl["CustomResponseBodies"] == BODIES, (
        f"CustomResponseBodies {acl.get('CustomResponseBodies')!r}"
    )
    assert acl["CaptchaConfig"] == CAPTCHA, f"CaptchaConfig {acl.get('CaptchaConfig')!r}"
    assert acl["ChallengeConfig"] == CHALLENGE, f"ChallengeConfig {acl.get('ChallengeConfig')!r}"
    assert sorted(acl["TokenDomains"]) == sorted(TOKEN_DOMAINS), (
        f"TokenDomains {acl.get('TokenDomains')!r}"
    )
    assert acl["AssociationConfig"] == ASSOCIATION, (
        f"AssociationConfig {acl.get('AssociationConfig')!r}"
    )
    rules = acl["Rules"]
    assert [r["Name"] for r in rules] == ["geo-gate"], f"rules read back {rules!r}"
    assert rules[0]["Action"] == BLOCK_ACTION, f"rule action {rules[0]['Action']!r}"
    assert rules[0]["Priority"] == 3, f"rule priority {rules[0]['Priority']!r}"
    assert rules[0]["Statement"] == rule["Statement"], f"rule statement {rules[0]['Statement']!r}"
    assert rules[0]["VisibilityConfig"] == _visibility("geogate"), (
        f"rule VisibilityConfig {rules[0]['VisibilityConfig']!r}"
    )
    assert acl["VisibilityConfig"] == _visibility("aclcfg"), (
        f"web ACL VisibilityConfig {acl['VisibilityConfig']!r}"
    )
    assert acl["Capacity"] == GEO_RULE_WCU, (
        f"one geo match rule should cost {GEO_RULE_WCU} WCU, the web ACL reports {acl['Capacity']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
