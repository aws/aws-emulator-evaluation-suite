"""list-resolver-rules-name-filtered-pages-concatenate-to-the-unpaged-list."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-resolver-rules-name-filtered-pages-concatenate-to-the-unpaged-list"
GROUP = "resolver-rule"
SERVICES = ["route53resolver"]

_RULES = 3


def _delete_rule(r53r, rule_id: str) -> None:
    """Delete the rule and wait until a read no longer finds it."""
    try:
        r53r.delete_resolver_rule(ResolverRuleId=rule_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 120
    while True:
        try:
            r53r.get_resolver_rule(ResolverRuleId=rule_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("a deleted resolver rule was still readable after 120 s")
        time.sleep(2)


def _paged(r53r, name: str, page_size: int | None) -> tuple[list[str], list[int], list]:
    """Rule ids in page order, each page's size, and each page's echoed MaxResults."""
    ids: list[str] = []
    sizes: list[int] = []
    echoed: list = []
    token = None
    for _ in range(20):
        kwargs = {"Filters": [{"Name": "Name", "Values": [name]}]}
        if page_size is not None:
            kwargs["MaxResults"] = page_size
        if token:
            kwargs["NextToken"] = token
        page = r53r.list_resolver_rules(**kwargs)
        rules = page["ResolverRules"]
        ids.extend(r["Id"] for r in rules)
        sizes.append(len(rules))
        echoed.append(page.get("MaxResults"))
        token = page.get("NextToken")
        if not token:
            return ids, sizes, echoed
    raise AssertionError(f"ListResolverRules still returned a NextToken after 20 pages: {ids!r}")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListResolverRules filtered by a shared Name and paged one or two rules at a time returns
    pages that concatenate to the unpaged filtered list, each rule exactly once, MaxResults echoed.
    """
    r53r = ctx.client("route53resolver")
    shared_name = ctx.unique_name("sim2real-rr-")

    created: list[str] = []
    for i in range(_RULES):
        rule = r53r.create_resolver_rule(
            CreatorRequestId=ctx.unique_name(f"sim2real-rr-{i}-"),
            Name=shared_name,
            RuleType="SYSTEM",
            DomainName=f"zone{i}.{shared_name}.example.com",
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["ResolverRule"]
        ctx.on_cleanup(lambda r=rule["Id"]: _delete_rule(r53r, r))
        assert re.fullmatch(r"rslvr-rr-[0-9a-f]+", rule["Id"]), (
            f"CreateResolverRule returned an Id shaped {rule['Id'][:9]!r}..."
        )
        assert rule["Name"] == shared_name, f"CreateResolverRule named the rule {rule['Name']!r}"
        created.append(rule["Id"])

    deadline = time.monotonic() + 60
    while True:
        unpaged, unpaged_sizes, _ = _paged(r53r, shared_name, None)
        if sorted(unpaged) == sorted(created) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert sorted(unpaged) == sorted(created), (
        f"ListResolverRules filtered by Name lists {len(unpaged)} rule(s), not the {_RULES} created"
    )
    assert unpaged_sizes == [_RULES], (
        f"an unpaged ListResolverRules of {_RULES} rules came back in pages {unpaged_sizes!r}"
    )

    for page_size in (1, 2):
        paged, sizes, echoed = _paged(r53r, shared_name, page_size)
        assert all(n <= page_size for n in sizes), (
            f"MaxResults={page_size} returned a page larger than that: sizes {sizes!r}"
        )
        assert echoed == [page_size] * len(sizes), (
            f"MaxResults={page_size} was echoed per page as {echoed!r}"
        )
        assert len(paged) == len(set(paged)), (
            f"MaxResults={page_size} returned a rule twice across pages: sizes {sizes!r}"
        )
        assert paged == unpaged, (
            f"pages of {page_size} concatenate to a different list than the unpaged one: "
            f"{len(paged)} vs {len(unpaged)} rules, same order {paged == unpaged}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
