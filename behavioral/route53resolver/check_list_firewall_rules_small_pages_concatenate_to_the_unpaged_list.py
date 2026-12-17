"""list-firewall-rules-small-pages-concatenate-to-the-unpaged-list."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-firewall-rules-small-pages-concatenate-to-the-unpaged-list"
GROUP = "firewall-rule"
SERVICES = ["route53resolver"]

_PRIORITIES = (100, 200, 300, 400)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except the given not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_domain_list(r53r, list_id: str) -> None:
    """Delete a domain list once no rule references it, waiting out a rule delete still settling."""
    for attempt in range(8):
        try:
            r53r.delete_firewall_domain_list(FirewallDomainListId=list_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 15))


def _paged(r53r, group_id: str, page_size: int | None) -> tuple[list[str], list[int]]:
    """Rule names in the order the pages return them, and the size of each page."""
    names: list[str] = []
    sizes: list[int] = []
    token = None
    for _ in range(20):
        kwargs = {"FirewallRuleGroupId": group_id}
        if page_size is not None:
            kwargs["MaxResults"] = page_size
        if token:
            kwargs["NextToken"] = token
        page = r53r.list_firewall_rules(**kwargs)
        rules = page["FirewallRules"]
        names.extend(r["Name"] for r in rules)
        sizes.append(len(rules))
        token = page.get("NextToken")
        if not token:
            return names, sizes
    raise AssertionError(f"ListFirewallRules still returned a NextToken after 20 pages: {names!r}")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListFirewallRules paged one rule and three rules at a time returns pages that concatenate
    to the unpaged list, in the same order, with every rule of the group exactly once.
    """
    r53r = ctx.client("route53resolver")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    group_id = r53r.create_firewall_rule_group(
        CreatorRequestId=ctx.unique_name("sim2real-frg-"),
        Name=ctx.unique_name("sim2real-frg-"),
        Tags=tag,
    )["FirewallRuleGroup"]["Id"]
    ctx.on_cleanup(_teardown(
        lambda g=group_id: r53r.delete_firewall_rule_group(FirewallRuleGroupId=g),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(r"rslvr-frg-[0-9a-f]+", group_id), (
        f"CreateFirewallRuleGroup returned an Id shaped {group_id[:10]!r}..."
    )

    expected: list[str] = []
    for priority in _PRIORITIES:
        list_id = r53r.create_firewall_domain_list(
            CreatorRequestId=ctx.unique_name("sim2real-fdl-"),
            Name=ctx.unique_name(f"sim2real-fdl-{priority}-"),
            Tags=tag,
        )["FirewallDomainList"]["Id"]
        ctx.on_cleanup(lambda d=list_id: _delete_domain_list(r53r, d))

        rule_name = ctx.unique_name(f"sim2real-fr-{priority}-")
        created = r53r.create_firewall_rule(
            CreatorRequestId=ctx.unique_name("sim2real-fr-"),
            FirewallRuleGroupId=group_id,
            FirewallDomainListId=list_id,
            Priority=priority,
            Action="ALERT",
            Name=rule_name,
        )["FirewallRule"]
        ctx.on_cleanup(_teardown(
            lambda g=group_id, d=list_id: r53r.delete_firewall_rule(
                FirewallRuleGroupId=g, FirewallDomainListId=d
            ),
            "ResourceNotFoundException",
        ))
        assert created["Name"] == rule_name, f"CreateFirewallRule named the rule {created['Name']!r}"
        expected.append(rule_name)

    unpaged, unpaged_sizes = _paged(r53r, group_id, None)
    assert unpaged_sizes == [len(_PRIORITIES)], (
        f"an unpaged ListFirewallRules of {len(_PRIORITIES)} rules came back in pages {unpaged_sizes!r}"
    )
    assert sorted(unpaged) == sorted(expected), (
        f"the unpaged list holds {sorted(unpaged)!r}, expected the rules created {sorted(expected)!r}"
    )

    for page_size in (1, 3):
        paged, sizes = _paged(r53r, group_id, page_size)
        assert all(n <= page_size for n in sizes), (
            f"MaxResults={page_size} returned a page larger than that: sizes {sizes!r}"
        )
        assert len(paged) == len(set(paged)), (
            f"MaxResults={page_size} returned a rule twice across pages: {paged!r}"
        )
        assert paged == unpaged, (
            f"pages of {page_size} concatenate to {paged!r}, not the unpaged list {unpaged!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
