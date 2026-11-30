"""cp-search-logical-operator-and-excludes-what-or-includes."""

from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cp-search-logical-operator-and-excludes-what-or-includes"
GROUP = "profile-search"
SERVICES = ["customer-profiles"]


def _make_domain(ctx, **kw) -> str:
    """A fresh, tagged domain under ctx.unique_name, with its delete registered immediately."""
    cp = ctx.client("customer-profiles")
    name = ctx.unique_name("sim2real-behav-cp-")
    kw.setdefault("DefaultExpirationDays", 366)
    kw.setdefault("Tags", {"sim2real": CHECK})
    cp.create_domain(DomainName=name, **kw)
    ctx.on_cleanup(lambda: cp.delete_domain(DomainName=name))
    return name


def _synthetic_account(token: str, salt: str) -> str:
    """A synthetic 12-digit account number derived from this run's token, kept outside the
    real-account space by a leading 7."""
    digest = hashlib.sha256((token + salt).encode()).hexdigest()
    return "7" + f"{int(digest[:16], 16) % 10 ** 11:011d}"


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _search_all(cp, domain: str, key: str, value: str) -> list[dict]:
    """Every matching profile, hand-rolled over NextToken.

    SearchProfiles has NO paginator — cp.can_paginate("search_profiles") is False — so
    following "always paginate" through get_paginator would raise instead of paginating.
    """
    items: list[dict] = []
    token = None
    while True:
        kwargs = {"DomainName": domain, "KeyName": key, "Values": [value], "MaxResults": 20}
        if token:
            kwargs["NextToken"] = token
        resp = cp.search_profiles(**kwargs)
        items.extend(resp.get("Items") or [])
        token = resp.get("NextToken")
        if not token:
            return items


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """The same two search keys over the same profile return nothing under AND and the profile
    under OR, whose FoundByItems names only the key that matched — so an emulator ignoring
    LogicalOperator, or echoing every requested key into FoundByItems, fails only here.
    """
    cp = ctx.client("customer-profiles")
    token = ctx.unique_name("sim2real-behav-cp-tok-")
    domain = _make_domain(ctx)
    account = _synthetic_account(token, "logic")

    profile_id = cp.create_profile(
        DomainName=domain, AccountNumber=account, EmailAddress="grace@example.com",
    )["ProfileId"]
    _poll(
        lambda: _search_all(cp, domain, "_account", account),
        lambda got: len(got) == 1,
        timeout_s=60.0, interval_s=2.0, description="the profile is indexed",
    )

    absent_email = [{"KeyName": "_email", "Values": ["nobody@example.invalid"]}]
    conjunction = cp.search_profiles(
        DomainName=domain, KeyName="_account", Values=[account],
        AdditionalSearchKeys=absent_email, LogicalOperator="AND",
    ).get("Items") or []
    assert conjunction == [], (
        f"LogicalOperator=AND over a matching _account and a non-matching _email returned "
        f"{conjunction!r}; both keys must match"
    )

    disjunction = cp.search_profiles(
        DomainName=domain, KeyName="_account", Values=[account],
        AdditionalSearchKeys=absent_email, LogicalOperator="OR",
    ).get("Items") or []
    assert len(disjunction) == 1, (
        f"LogicalOperator=OR over the SAME two keys returned {len(disjunction)} items "
        f"({disjunction!r}); the matching _account alone must satisfy it"
    )
    assert disjunction[0]["ProfileId"] == profile_id, (
        f"OR found ProfileId {disjunction[0]['ProfileId']!r}, expected {profile_id!r}"
    )
    assert disjunction[0]["FoundByItems"] == [{"KeyName": "_account", "Values": [account]}], (
        f"under OR, FoundByItems is {disjunction[0].get('FoundByItems')!r}; only the key that "
        f"actually matched belongs there"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
