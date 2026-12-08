"""unlisted-content-category-firewall-rule-rejected."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unlisted-content-category-firewall-rule-rejected"
GROUP = "dns-firewall"
SERVICES = ["route53resolver"]

_VARIANT = "FirewallAdvancedContentCategory"
_UNLISTED = "NO_SUCH_CONTENT_CATEGORY"


def _undo_unless_gone(undo, *not_found: str):
    """Run ``undo()`` at cleanup; any error but the resource's own not-found codes propagates."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return go


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, naming what was returned."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but returned {got!r}")


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateFirewallRule refuses a content category ListFirewallRuleTypes does not list, leaves
    the rule group without that rule, and accepts the same request naming a listed category.
    """
    r53r = ctx.client("route53resolver")

    listing = r53r.list_firewall_rule_types(RuleType=_VARIANT, MaxResults=100)
    categories = sorted(row["Value"] for row in listing["FirewallRuleTypes"])
    assert categories, "ListFirewallRuleTypes lists no content categories"
    assert _UNLISTED not in categories, f"{_UNLISTED!r} is a listed content category"
    listed_category = categories[-1]

    group_name = ctx.unique_name("sim2real-uncat-")
    group_id = r53r.create_firewall_rule_group(
        CreatorRequestId=str(uuid.uuid4()),
        Name=group_name,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["FirewallRuleGroup"]["Id"]
    ctx.on_cleanup(
        _undo_unless_gone(
            lambda gid=group_id: r53r.delete_firewall_rule_group(FirewallRuleGroupId=gid),
            "ResourceNotFoundException",
        )
    )
    assert group_id.startswith("rslvr-frg-"), f"the rule group id has the shape {group_id[:10]!r}"

    rule_name = ctx.unique_name("sim2real-uncatrule-")

    def _create(category: str) -> dict:
        return r53r.create_firewall_rule(
            CreatorRequestId=str(uuid.uuid4()),
            FirewallRuleGroupId=group_id,
            Priority=200,
            Action="ALERT",
            Name=rule_name,
            FirewallRuleType={_VARIANT: {"Category": category}},
        )

    code, message = _refusal(lambda: _create(_UNLISTED))
    got = (code, re.sub(r' Trace Id: "[^"]*"$', "", message))
    assert got == ("ValidationException", f"[RSLVR-02610] Invalid FirewallRuleType value: {_UNLISTED}"), (
        f"an unlisted content category was refused with {got!r}"
    )

    after_refusal = r53r.list_firewall_rules(FirewallRuleGroupId=group_id)["FirewallRules"]
    assert after_refusal == [], (
        f"the refused request left {len(after_refusal)} rule(s) in the rule group"
    )

    accepted = _create(listed_category)["FirewallRule"]
    rule_id = accepted.get("FirewallThreatProtectionId")
    ctx.on_cleanup(
        _undo_unless_gone(
            lambda gid=group_id, rid=rule_id: r53r.delete_firewall_rule(
                FirewallRuleGroupId=gid, FirewallThreatProtectionId=rid
            ),
            "ResourceNotFoundException",
        )
    )
    assert isinstance(rule_id, str) and rule_id.startswith("rslvr-"), (
        f"the listed-category rule came back with FirewallThreatProtectionId {rule_id!r}"
    )
    assert accepted.get("FirewallRuleType") == {_VARIANT: {"Category": listed_category}}, (
        f"the accepted rule echoed FirewallRuleType {accepted.get('FirewallRuleType')!r}"
    )

    now_listed = r53r.list_firewall_rules(FirewallRuleGroupId=group_id)["FirewallRules"]
    assert [r["Name"] for r in now_listed] == [rule_name], (
        f"after the accepted request the rule group lists {len(now_listed)} rule(s)"
    )
    assert now_listed[0].get("FirewallRuleType") == {_VARIANT: {"Category": listed_category}}, (
        f"the listed rule shows FirewallRuleType {now_listed[0].get('FirewallRuleType')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
