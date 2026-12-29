"""anti-ddos-sixth-exempt-uri-regex-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "anti-ddos-sixth-exempt-uri-regex-rejected"
GROUP = "managed-rule-groups"
SERVICES = ["wafv2"]

_SCOPE = "REGIONAL"
_GROUP_NAME = "AWSManagedRulesAntiDDoSRuleSet"
_UUID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")  # EntityId and LockToken pattern
_LIMIT = 5  # ClientSideAction: between 1 and 5 exempt URI regexes while challenges are ENABLED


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


def _rule(usage: str, regexes: list[str]) -> dict:
    """A web ACL rule referencing the anti-DDoS group with the given challenge usage and regexes."""
    action = {"UsageOfAction": usage, "ExemptUriRegularExpressions": [{"RegexString": r} for r in regexes]}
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


def _statement_text(regexes: list[str]) -> str:
    """How WAF renders the sent statement, ENABLED with ``regexes``, in its refusal."""
    listed = ", ".join(f"Regex(regexString={r})" for r in regexes)
    challenge = (
        f"ClientSideAction(usageOfAction=ENABLED, sensitivity=null, "
        f"exemptUriRegularExpressions=[{listed}])"
    )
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
    """With anti-DDoS challenges ENABLED, five exempt URI regexes are accepted and a sixth fails
    WAFInvalidParameterException, leaving the web ACL unchanged; DISABLED ignores the count.

    Reference: https://docs.aws.amazon.com/waf/latest/APIReference/API_ClientSideAction.html
    """
    waf = ctx.client("wafv2")
    name = ctx.unique_name("sim2real-ddos6-")
    regexes = [f"/static{i}/" for i in range(_LIMIT + 1)]

    summary = waf.create_web_acl(
        Name=name, Scope=_SCOPE, DefaultAction={"Allow": {}}, Rules=[],
        VisibilityConfig=_visibility("ddos6"), Tags=[{"Key": "sim2real", "Value": CHECK}],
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

    capacity = waf.describe_managed_rule_group(
        VendorName="AWS", Name=_GROUP_NAME, Scope=_SCOPE)["Capacity"]
    at_limit = waf.check_capacity(Scope=_SCOPE, Rules=[_rule("ENABLED", regexes[:_LIMIT])])
    assert at_limit["Capacity"] == capacity, (
        f"CheckCapacity with {_LIMIT} exempt regexes is {at_limit['Capacity']!r}, "
        f"the group reports {capacity!r}"
    )
    disabled = waf.check_capacity(Scope=_SCOPE, Rules=[_rule("DISABLED", regexes)])
    assert disabled["Capacity"] == capacity, (
        f"CheckCapacity with challenges DISABLED and {len(regexes)} regexes is "
        f"{disabled['Capacity']!r}, the group reports {capacity!r}"
    )

    token = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)["LockToken"]
    assert _UUID.fullmatch(token or ""), f"GetWebACL returned LockToken {token!r}, not a UUID"
    got = _refusal(lambda: waf.update_web_acl(
        Name=name, Scope=_SCOPE, Id=acl_id, LockToken=token, DefaultAction={"Allow": {}},
        Rules=[_rule("ENABLED", regexes)], VisibilityConfig=_visibility("ddos6"),
    ))
    assert got == (
        "WAFInvalidParameterException",
        "Error reason: AWSManagedRulesAntiDDoSRuleSet managed rule group config must have less than "
        "or equal to five RegularExpressions in ExemptUriRegularExpressions if UsageOfAction for "
        f"Challenge is ENABLED, field: MANAGED_RULE_GROUP_CONFIG, parameter: {_statement_text(regexes)}",
    ), f"UpdateWebACL with {len(regexes)} exempt regexes answered {got!r}"

    after = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)
    assert after["WebACL"]["Rules"] == [], f"the refused update left rules {after['WebACL']['Rules']!r}"
    assert after["LockToken"] == token, "the refused update still rotated the web ACL's LockToken"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
