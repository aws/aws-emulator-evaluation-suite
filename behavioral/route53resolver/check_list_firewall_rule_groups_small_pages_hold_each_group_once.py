"""list-firewall-rule-groups-small-pages-hold-each-group-once."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-firewall-rule-groups-small-pages-hold-each-group-once"
GROUP = "firewall-rule-group"
SERVICES = ["route53resolver"]

_MARK = [{"Key": "sim2real", "Value": "firewall-rule-group-paging"}]
_PAGE = 2
_GROUPS = 3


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


def _full_listing(r53) -> list:
    """Ids from a listing at the default page size, following every token."""
    ids = []
    for page in r53.get_paginator("list_firewall_rule_groups").paginate():
        ids.extend(item["Id"] for item in page["FirewallRuleGroups"])
    return ids


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListFirewallRuleGroups at MaxResults 2 hands out a NextToken while groups remain, never more
    than 2 per page, and its pages together hold each of the caller's groups exactly once.
    """
    r53 = ctx.client("route53resolver")
    own = []
    for _ in range(_GROUPS):
        group = r53.create_firewall_rule_group(
            CreatorRequestId=ctx.unique_name("sim2real-page-crid-"),
            Name=ctx.unique_name("sim2real-page-frg-"),
            Tags=_MARK,
        )["FirewallRuleGroup"]
        group_id = group["Id"]
        ctx.on_cleanup(_teardown(
            lambda g=group_id: r53.delete_firewall_rule_group(FirewallRuleGroupId=g),
            "ResourceNotFoundException",
        ))
        assert re.fullmatch(r"rslvr-frg-[0-9a-f]+", group_id), f"rule group id has shape {group_id!r}"
        own.append(group_id)

    left = ctx.time_left()
    budget = 120.0 if left is None else max(5.0, min(120.0, left - 30))
    deadline = time.monotonic() + budget
    while not set(own) <= set(_full_listing(r53)):
        if time.monotonic() > deadline:
            raise AssertionError(f"the {_GROUPS} new groups were not all listed after {budget}s")
        time.sleep(1)

    paged, tokens, sizes = [], 0, []
    kwargs = {"MaxResults": _PAGE}
    for _ in range(60):
        page = r53.list_firewall_rule_groups(**kwargs)
        items = page["FirewallRuleGroups"]
        sizes.append(len(items))
        paged.extend(item["Id"] for item in items)
        token = page.get("NextToken")
        if not token:
            break
        assert isinstance(token, str) and token, f"NextToken came back as {token!r}"
        tokens += 1
        kwargs = {"MaxResults": _PAGE, "NextToken": token}
    else:
        raise AssertionError(f"the listing still handed out a NextToken after 60 pages of {_PAGE}")

    assert max(sizes) <= _PAGE, f"page sizes were {sizes!r}, none may exceed MaxResults {_PAGE}"
    assert tokens >= 1, f"{len(paged)} groups came back at MaxResults {_PAGE} with no NextToken"
    counts = {g: paged.count(g) for g in own}
    assert all(n == 1 for n in counts.values()), (
        f"across pages of {_PAGE} each own group should appear once; counts were {sorted(counts.values())!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
