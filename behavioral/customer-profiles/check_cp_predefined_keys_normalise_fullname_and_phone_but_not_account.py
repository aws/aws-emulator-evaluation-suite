"""cp-predefined-keys-normalise-fullname-and-phone-but-not-account."""

from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cp-predefined-keys-normalise-fullname-and-phone-but-not-account"
GROUP = "profile-search"
SERVICES = ["customer-profiles"]


def _make_domain(ctx, **kw) -> str:
    """A fresh domain under ctx.unique_name, with its delete registered immediately."""
    cp = ctx.client("customer-profiles")
    name = ctx.unique_name("sim2real-behav-cp-")
    kw.setdefault("DefaultExpirationDays", 366)
    kw.setdefault("Tags", {"sim2real": CHECK})
    cp.create_domain(DomainName=name, **kw)
    ctx.on_cleanup(lambda: cp.delete_domain(DomainName=name))
    return name


def _synthetic_account(token: str, salt: str) -> str:
    """A synthetic 12-digit account number derived from this run's token.

    Derived from the run token rather than pinned to a literal 12-digit string, because a
    literal account id in a corpus check is both a fixed physical name and a credential-shaped
    string the finalizer scans for. The leading 7 keeps it outside the real-account space.
    """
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
    """The _fullName index lowercases, the _phone index strips punctuation, and _account matches
    only the exact value with no prefix match — each measured through FoundByItems, which names
    the stored form rather than the value as written.
    """
    cp = ctx.client("customer-profiles")
    token = ctx.unique_name("sim2real-behav-cp-tok-")
    domain = _make_domain(ctx)
    account = _synthetic_account(token, "norm")

    cp.create_profile(
        DomainName=domain, AccountNumber=account, FirstName="Grace", LastName="Hopper",
        PhoneNumber="+15550100",
    )
    _poll(
        lambda: _search_all(cp, domain, "_account", account),
        lambda got: len(got) == 1,
        timeout_s=60.0, interval_s=2.0, description="the profile is indexed",
    )

    by_name = _search_all(cp, domain, "_fullName", "Grace Hopper")
    assert len(by_name) == 1, f"_fullName search returned {len(by_name)} items: {by_name!r}"
    assert by_name[0]["FoundByItems"] == [{"KeyName": "_fullName", "Values": ["grace hopper"]}], (
        f"_fullName FoundByItems is {by_name[0].get('FoundByItems')!r}; real AWS stores the "
        f"lowercased form 'grace hopper', not the value as written"
    )

    by_phone = _search_all(cp, domain, "_phone", "+15550100")
    assert len(by_phone) == 1, f"_phone search returned {len(by_phone)} items: {by_phone!r}"
    assert by_phone[0]["FoundByItems"] == [{"KeyName": "_phone", "Values": ["15550100"]}], (
        f"_phone FoundByItems is {by_phone[0].get('FoundByItems')!r}; real AWS strips the '+' "
        f"before indexing"
    )

    by_prefix = _search_all(cp, domain, "_account", account[:-1])
    assert by_prefix == [], (
        f"_account matched the prefix {account[:-1]!r} and returned {by_prefix!r}; the account "
        f"index is exact, not a prefix scan"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
