"""cp-domain-stats-profilecount-converges-to-the-profiles-created."""

from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cp-domain-stats-profilecount-converges-to-the-profiles-created"
GROUP = "domain-metering"
SERVICES = ["customer-profiles"]


def _make_domain(ctx, **kw) -> str:
    """A fresh domain under ctx.unique_name, with its delete registered immediately."""
    cp = ctx.client("customer-profiles")
    name = ctx.unique_name("sim2real-behav-cp-")
    kw.setdefault("DefaultExpirationDays", 366)
    domain_tags = kw.pop("Tags", {"sim2real:managed": "true"})
    cp.create_domain(DomainName=name, Tags=domain_tags, **kw)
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


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetDomain's Stats.ProfileCount and MeteringProfileCount both converge to the number of
    profiles written, well after the fast search index already reflects them — two independent
    views of the same writes, on two different clocks.
    """
    cp = ctx.client("customer-profiles")
    token = ctx.unique_name("sim2real-behav-cp-tok-")
    domain = _make_domain(ctx)
    first = _synthetic_account(token, "s1")
    second = _synthetic_account(token, "s2")

    cp.create_profile(DomainName=domain, AccountNumber=first)
    cp.create_profile(DomainName=domain, AccountNumber=second)

    # The search index is the fast view. Assert it first so a Stats timeout below cannot be
    # confused with the writes never having landed.
    indexed = _poll(
        lambda: len(_search_all(cp, domain, "_account", first))
        + len(_search_all(cp, domain, "_account", second)),
        lambda got: got == 2,
        timeout_s=60.0, interval_s=2.0, description="both profiles are indexed for search",
    )
    assert indexed == 2, f"the search index sees {indexed} of the 2 profiles written"

    stats = _poll(
        lambda: cp.get_domain(DomainName=domain)["Stats"],
        lambda got: got["ProfileCount"] == 2,
        timeout_s=240.0, interval_s=5.0,
        description="GetDomain Stats.ProfileCount converges to 2",
    )
    assert stats["ProfileCount"] == 2, (
        f"Stats.ProfileCount is {stats['ProfileCount']!r} after two CreateProfile calls"
    )
    assert stats["MeteringProfileCount"] == 2, (
        f"Stats.MeteringProfileCount is {stats['MeteringProfileCount']!r}, expected it to track "
        f"ProfileCount at 2"
    )
    assert stats["ObjectCount"] == 2, (
        f"Stats.ObjectCount is {stats['ObjectCount']!r}; each profile is one object, so 2 "
        f"profiles is 2 objects"
    )
    assert stats["TotalSize"] > 0, (
        f"Stats.TotalSize is {stats['TotalSize']!r} for a domain holding 2 profiles"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
