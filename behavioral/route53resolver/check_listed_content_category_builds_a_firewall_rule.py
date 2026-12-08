"""listed-content-category-builds-a-firewall-rule."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "listed-content-category-builds-a-firewall-rule"
GROUP = "dns-firewall"
SERVICES = ["route53resolver"]

_VARIANT = "FirewallAdvancedContentCategory"
_PAGE = 10


def _gone_ok(undo, *not_found: str):
    """A cleanup that runs ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _paged_definitions(r53r, size: int) -> tuple[list[dict], list[tuple[int, bool]]]:
    """Every content-category definition read in pages of ``size`` through NextToken, with
    each page's (row count, carried a NextToken)."""
    seen: list[dict] = []
    pages: list[tuple[int, bool]] = []
    token = None
    for _ in range(30):
        kwargs = {"RuleType": _VARIANT, "MaxResults": size}
        if token:
            kwargs["NextToken"] = token
        page = r53r.list_firewall_rule_types(**kwargs)
        batch = page["FirewallRuleTypes"]
        assert len(batch) <= size, (
            f"a page asked for at most {size} definitions and returned {len(batch)}"
        )
        seen.extend(batch)
        token = page.get("NextToken")
        pages.append((len(batch), bool(token)))
        if not token:
            return seen, pages
    raise AssertionError(f"the listing still returned a NextToken after 30 pages ({len(seen)} rows)")


@tags("axis:happy-path", "cap:c1", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListFirewallRuleTypes filtered to the AWS-managed content categories spans several small
    pages through NextToken to the same set pages of 100 return, each row of that variant with no
    subscription; a listed category builds a DNS Firewall rule that lists with it until deleted.
    """
    r53r = ctx.client("route53resolver")

    paged, small_pages = _paged_definitions(r53r, _PAGE)
    assert paged, "the content-category listing returned no definitions"
    assert small_pages[0] == (_PAGE, True), (
        f"the first page of {_PAGE} held {small_pages[0][0]} rows, NextToken present: {small_pages[0][1]}; "
        "the listing was expected to span more than one page"
    )
    for row in paged:
        assert row.get("RuleType") == _VARIANT, (
            f"the RuleType filter let through a row of variant {row.get('RuleType')!r}"
        )
        assert isinstance(row.get("Value"), str) and row["Value"], f"a row has Value {row.get('Value')!r}"
        assert isinstance(row.get("DisplayName"), str) and row["DisplayName"], (
            f"row {row['Value']!r} has DisplayName {row.get('DisplayName')!r}"
        )
        assert isinstance(row.get("Description"), str) and row["Description"], (
            f"row {row['Value']!r} has Description {row.get('Description')!r}"
        )
        assert "SubscriptionInfo" not in row, (
            f"AWS-managed category {row['Value']!r} carries SubscriptionInfo {row['SubscriptionInfo']!r}"
        )
    paged_values = [row["Value"] for row in paged]
    assert len(set(paged_values)) == len(paged_values), (
        f"paging returned a category twice: {sorted(v for v in paged_values if paged_values.count(v) > 1)}"
    )

    whole, _ = _paged_definitions(r53r, 100)
    whole_values = {row["Value"] for row in whole}
    assert len(whole_values) == len(whole), "pages of 100 returned a category twice"
    assert whole_values == set(paged_values), (
        f"pages of {_PAGE} and pages of 100 disagree: only in pages of {_PAGE} "
        f"{sorted(set(paged_values) - whole_values)}, only in pages of 100 {sorted(whole_values - set(paged_values))}"
    )

    category = sorted(paged_values)[0]

    group_name = ctx.unique_name("sim2real-ctcat-")
    group = r53r.create_firewall_rule_group(
        CreatorRequestId=str(uuid.uuid4()),
        Name=group_name,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["FirewallRuleGroup"]
    group_id = group["Id"]
    ctx.on_cleanup(
        _gone_ok(lambda gid=group_id: r53r.delete_firewall_rule_group(FirewallRuleGroupId=gid),
                 "ResourceNotFoundException")
    )
    assert group_id.startswith("rslvr-frg-"), f"the rule group id has the shape {group_id[:10]!r}"

    rule_name = ctx.unique_name("sim2real-ctrule-")
    created = r53r.create_firewall_rule(
        CreatorRequestId=str(uuid.uuid4()),
        FirewallRuleGroupId=group_id,
        Priority=100,
        Action="ALERT",
        Name=rule_name,
        FirewallRuleType={_VARIANT: {"Category": category}},
    )["FirewallRule"]
    rule_id = created.get("FirewallThreatProtectionId")
    ctx.on_cleanup(
        _gone_ok(
            lambda gid=group_id, rid=rule_id: r53r.delete_firewall_rule(
                FirewallRuleGroupId=gid, FirewallThreatProtectionId=rid
            ),
            "ResourceNotFoundException",
        )
    )
    assert isinstance(rule_id, str) and rule_id.startswith("rslvr-"), (
        f"the content-category rule came back with FirewallThreatProtectionId {rule_id!r}"
    )
    assert created["FirewallRuleGroupId"] == group_id, "the new rule names another rule group"
    assert created["Name"] == rule_name and created["Priority"] == 100 and created["Action"] == "ALERT", (
        f"the new rule echoed Name/Priority/Action as {'its own name' if created['Name'] == rule_name else 'another name'}"
        f"/{created['Priority']!r}/{created['Action']!r}, expected its own name/100/'ALERT'"
    )
    assert created.get("FirewallRuleType") == {_VARIANT: {"Category": category}}, (
        f"the new rule echoed FirewallRuleType {created.get('FirewallRuleType')!r}, "
        f"expected the {category!r} content category"
    )
    assert "FirewallDomainListId" not in created, (
        f"a content-category rule carries a FirewallDomainListId {created.get('FirewallDomainListId')!r}"
    )

    rules = r53r.list_firewall_rules(FirewallRuleGroupId=group_id)["FirewallRules"]
    mine = [r for r in rules if r["Name"] == rule_name]
    assert len(mine) == 1, f"ListFirewallRules shows {len(mine)} rules with the new rule's name"
    listed = mine[0]
    assert listed.get("FirewallThreatProtectionId") == rule_id, "the listed rule has another id"
    assert listed.get("FirewallRuleType") == {_VARIANT: {"Category": category}}, (
        f"ListFirewallRules shows FirewallRuleType {listed.get('FirewallRuleType')!r} for the rule"
    )

    r53r.delete_firewall_rule(FirewallRuleGroupId=group_id, FirewallThreatProtectionId=rule_id)
    remaining = r53r.list_firewall_rules(FirewallRuleGroupId=group_id)["FirewallRules"]
    assert not [r for r in remaining if r["Name"] == rule_name], (
        "the deleted content-category rule is still listed in its rule group"
    )

    try:
        again = r53r.delete_firewall_rule(FirewallRuleGroupId=group_id, FirewallThreatProtectionId=rule_id)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        message = re.sub(r' Trace Id: "[^"]*"$', "", exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError(f"deleting the already-deleted rule again succeeded with {again!r}")
    masked = message.replace(rule_id, "<rule-id>").replace(group_id, "<group-id>")
    assert (code, masked) == (
        "ResourceNotFoundException",
        "[RSLVR-02004] Can\u2019t locate the rule for the Firewall rule group ID: "
        '"<group-id>" and Firewall threat protection ID "<rule-id>".',
    ), (
        f"deleting the already-deleted rule again was refused with {(code, masked)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
