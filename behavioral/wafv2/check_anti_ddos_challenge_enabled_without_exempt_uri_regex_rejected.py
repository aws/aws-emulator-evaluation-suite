"""anti-ddos-challenge-enabled-without-exempt-uri-regex-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "anti-ddos-challenge-enabled-without-exempt-uri-regex-rejected"
GROUP = "managed-rule-groups"
SERVICES = ["wafv2"]

_SCOPE = "REGIONAL"
_GROUP_NAME = "AWSManagedRulesAntiDDoSRuleSet"
_UUID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")  # EntityId and LockToken pattern


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but answered {got!r}")


def _visibility(metric: str) -> dict:
    return {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False, "MetricName": metric}


def _challenge(regexes: list[str] | None) -> dict:
    """A ClientSideAction with challenges ENABLED and the given exempt URI regexes, if any."""
    action = {"UsageOfAction": "ENABLED"}
    if regexes is not None:
        action["ExemptUriRegularExpressions"] = [{"RegexString": r} for r in regexes]
    return action


def _rule(action: dict) -> dict:
    """A web ACL rule referencing the anti-DDoS group with ``action`` as its challenge setting."""
    config = {"AWSManagedRulesAntiDDoSRuleSet": {"ClientSideActionConfig": {"Challenge": action}}}
    return {
        "Name": "anti-ddos",
        "Priority": 0,
        "Statement": {"ManagedRuleGroupStatement": {
            "VendorName": "AWS", "Name": _GROUP_NAME, "ManagedRuleGroupConfigs": [config],
        }},
        "OverrideAction": {"None": {}},
        "VisibilityConfig": _visibility("antiddos"),
    }


def _statement_text() -> str:
    """How WAF renders the sent statement, ENABLED with no exempt regexes, in its refusal."""
    challenge = "ClientSideAction(usageOfAction=ENABLED, sensitivity=null, exemptUriRegularExpressions=null)"
    group_config = (
        f"AWSManagedRulesAntiDDoSRuleSet(clientSideActionConfig=ClientSideActionConfig("
        f"challenge={challenge}), sensitivityToBlock=null)"
    )
    config = (
        "ManagedRuleGroupConfig(loginPath=null, payloadType=null, usernameField=null, "
        "passwordField=null, aWSManagedRulesBotControlRuleSet=null, aWSManagedRulesATPRuleSet=null, "
        f"aWSManagedRulesACFPRuleSet=null, aWSManagedRulesAntiDDoSRuleSet={group_config}, "
        "aWSManagedRulesAISecurityRuleSet=null)"
    )
    return (
        f"ManagedRuleGroupStatement(vendorName=AWS, name={_GROUP_NAME}, version=null, "
        f"excludedRules=null, scopeDownStatement=null, managedRuleGroupConfigs=[{config}], "
        "ruleActionOverrides=null)"
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Enabling the anti-DDoS challenge rules requires at least one ExemptUriRegularExpressions
    entry: UpdateWebACL without one fails WAFInvalidParameterException and leaves the ACL unchanged.

    Reference: https://docs.aws.amazon.com/waf/latest/APIReference/API_ClientSideAction.html
    """
    waf = ctx.client("wafv2")
    name = ctx.unique_name("sim2real-ddosrx-")

    summary = waf.create_web_acl(
        Name=name, Scope=_SCOPE, DefaultAction={"Allow": {}}, Rules=[],
        Description="anti-DDoS challenge configuration", VisibilityConfig=_visibility("ddosrx"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    acl_id = summary["Id"]
    ctx.on_cleanup(_teardown(
        lambda: waf.delete_web_acl(
            Name=name, Scope=_SCOPE, Id=acl_id,
            LockToken=waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)["LockToken"],
        ),
        "WAFNonexistentItemException",
    ))
    assert _UUID.fullmatch(acl_id or ""), f"CreateWebACL returned Id {acl_id!r}, not a UUID"
    arn_shape = (
        rf"arn:[^:]+:wafv2:{re.escape(ctx.region)}:{ctx.account}:"
        rf"regional/webacl/{re.escape(name)}/{acl_id}"
    )
    assert re.fullmatch(arn_shape, summary.get("ARN") or ""), (
        f"CreateWebACL returned ARN {summary.get('ARN')!r}, not a regional web ACL ARN of {name!r}"
    )
    assert _UUID.fullmatch(summary.get("LockToken") or ""), (
        f"CreateWebACL returned LockToken {summary.get('LockToken')!r}, not a UUID"
    )

    # The legal neighbour: one exempt regex makes the same reference valid.
    neighbour = waf.check_capacity(Scope=_SCOPE, Rules=[_rule(_challenge([r"/assets/"]))])
    group = waf.describe_managed_rule_group(VendorName="AWS", Name=_GROUP_NAME, Scope=_SCOPE)
    assert neighbour["Capacity"] == group["Capacity"], (
        f"CheckCapacity with one exempt regex is {neighbour['Capacity']!r}, "
        f"the group reports {group['Capacity']!r}"
    )

    before = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)
    token = before["LockToken"]
    assert _UUID.fullmatch(token or ""), f"GetWebACL returned LockToken {token!r}, not a UUID"
    got = _refusal(lambda: waf.update_web_acl(
        Name=name, Scope=_SCOPE, Id=acl_id, LockToken=token, DefaultAction={"Allow": {}},
        Rules=[_rule(_challenge(None))], VisibilityConfig=_visibility("ddosrx"),
    ))
    assert got == (
        "WAFInvalidParameterException",
        "Error reason: AWSManagedRulesAntiDDoSRuleSet managed rule group config must have at least "
        "one RegularExpression in ExemptUriRegularExpressions if UsageOfAction for Challenge is "
        f"ENABLED, field: MANAGED_RULE_GROUP_CONFIG, parameter: {_statement_text()}",
    ), f"UpdateWebACL enabling challenges with no exempt regex answered {got!r}"

    after = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)
    assert after["WebACL"]["Rules"] == [], f"the refused update left rules {after['WebACL']['Rules']!r}"
    assert after["LockToken"] == token, "the refused update still rotated the web ACL's LockToken"

    # The same token still updates the ACL, so only the challenge setting was refused.
    waf.update_web_acl(
        Name=name, Scope=_SCOPE, Id=acl_id, LockToken=token, DefaultAction={"Allow": {}},
        Rules=[], Description="updated after the refusal", VisibilityConfig=_visibility("ddosrx"),
    )
    described = None
    for _ in range(10):  # a read straight after the update may not show it yet
        described = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)["WebACL"].get("Description")
        if described == "updated after the refusal":
            break
        time.sleep(2)
    assert described == "updated after the refusal", (
        f"the follow-up update left Description {described!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
