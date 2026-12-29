"""delete-firewall-manager-rule-groups-stale-lock-token-rejected-and-own-rule-kept."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-firewall-manager-rule-groups-stale-lock-token-rejected-and-own-rule-kept"
GROUP = "firewall-manager-rule-groups"
SERVICES = ["wafv2"]

_SCOPE = "REGIONAL"
_QUIET = {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False}
_LOCK_MESSAGE = (
    "AWS WAF couldn’t save your changes because someone changed the resource "
    "after you started to edit it. Reapply your changes."
)
_UUID = r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}"
_OWN_RULE = {
    "Name": "deny-probe-header",
    "Priority": 3,
    "Action": {"Block": {}},
    "VisibilityConfig": {**_QUIET, "MetricName": "denyprobeheader"},
    "Statement": {
        "ByteMatchStatement": {
            "SearchString": b"blocked-client",
            "FieldToMatch": {"SingleHeader": {"Name": "x-probe"}},
            "TextTransformations": [{"Priority": 0, "Type": "LOWERCASE"}],
            "PositionalConstraint": "EXACTLY",
        }
    },
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused, but AWS answered {answer!r}")


def _remove_acl(waf, name: str, acl_id: str) -> None:
    token = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)["LockToken"]
    waf.delete_web_acl(Name=name, Scope=_SCOPE, Id=acl_id, LockToken=token)


def _firewall_manager_view(acl: dict) -> tuple:
    """What Firewall Manager owns in ``acl``: its two flags and its two rule-group lists."""
    return (
        acl.get("ManagedByFirewallManager"),
        acl.get("RetrofittedByFirewallManager"),
        acl.get("PreProcessFirewallManagerRuleGroups", []),
        acl.get("PostProcessFirewallManagerRuleGroups", []),
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """On a web ACL with no Firewall Manager rule groups, DeleteFirewallManagerRuleGroups with a
    superseded lock token fails WAFOptimisticLockException; the current one succeeds and keeps the
    ACL's own rule. Removing a Firewall Manager rule group is not claimed.

    Reference: https://docs.aws.amazon.com/waf/latest/APIReference/API_DeleteFirewallManagerRuleGroups.html
    """
    waf = ctx.client("wafv2")
    name = ctx.unique_name("sim2real-fmsrg-acl-")[:128]
    summary = waf.create_web_acl(
        Name=name, Scope=_SCOPE, DefaultAction={"Allow": {}},
        VisibilityConfig={**_QUIET, "MetricName": "fmsrgacl"}, Rules=[_OWN_RULE],
        Description="first", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    acl_id, arn = summary["Id"], summary["ARN"]
    ctx.on_cleanup(_teardown(lambda: _remove_acl(waf, name, acl_id), "WAFNonexistentItemException"))
    assert isinstance(acl_id, str) and re.fullmatch(_UUID, acl_id), "CreateWebACL returned an Id that is not a UUID"
    arn_form = (
        rf"arn:aws[a-z-]*:wafv2:{re.escape(ctx.region)}:{re.escape(ctx.account)}:regional/webacl/"
        rf"{re.escape(name)}/{re.escape(acl_id)}"
    )
    assert isinstance(arn, str) and re.fullmatch(arn_form, arn), (
        "CreateWebACL returned an ARN not of the form "
        "arn:<partition>:wafv2:<region>:<account>:regional/webacl/<name>/<id>"
    )

    first = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)
    view = _firewall_manager_view(first["WebACL"])
    assert view == (False, False, [], []), f"a web ACL this account made reads as Firewall Manager's: {view!r}"
    own_rules = first["WebACL"]["Rules"]
    assert [r["Name"] for r in own_rules] == ["deny-probe-header"], (
        f"the new web ACL holds rules {[r['Name'] for r in own_rules]!r}"
    )
    stale = first["LockToken"]

    current = waf.update_web_acl(
        Name=name, Scope=_SCOPE, Id=acl_id, LockToken=stale, DefaultAction={"Allow": {}},
        VisibilityConfig={**_QUIET, "MetricName": "fmsrgacl"}, Rules=[_OWN_RULE], Description="second",
    )["NextLockToken"]
    assert current != stale, "UpdateWebACL handed back the token it was sent"

    got = _refused(lambda: waf.delete_firewall_manager_rule_groups(WebACLArn=arn, WebACLLockToken=stale))
    assert got == ("WAFOptimisticLockException", _LOCK_MESSAGE), (
        f"DeleteFirewallManagerRuleGroups with the superseded token answered {got!r}"
    )
    held = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)
    assert held["LockToken"] == current, "the refused call moved the web ACL's lock token"
    assert held["WebACL"].get("Description") == "second", (
        f"the refused call changed the description to {held['WebACL'].get('Description')!r}"
    )

    nxt = waf.delete_firewall_manager_rule_groups(WebACLArn=arn, WebACLLockToken=current)["NextWebACLLockToken"]
    after = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)
    assert after["LockToken"] == nxt and nxt != current, (
        "GetWebACL does not read the token DeleteFirewallManagerRuleGroups handed back, or it did not rotate"
    )
    assert after["WebACL"]["Rules"] == own_rules, (
        f"the web ACL's own rules became {[r['Name'] for r in after['WebACL']['Rules']]!r}"
    )
    view = _firewall_manager_view(after["WebACL"])
    assert view == (False, False, [], []), f"after the call the Firewall Manager view is {view!r}"

    got = _refused(lambda: waf.delete_firewall_manager_rule_groups(WebACLArn=arn, WebACLLockToken=current))
    assert got == ("WAFOptimisticLockException", _LOCK_MESSAGE), (
        f"reusing the token the successful call consumed answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
