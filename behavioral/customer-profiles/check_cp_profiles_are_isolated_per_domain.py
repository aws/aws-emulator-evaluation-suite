"""cp-profiles-are-isolated-per-domain."""

from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cp-profiles-are-isolated-per-domain"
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
    """The same AccountNumber written into two domains yields two distinct profiles, each visible
    only in its own domain: a search for it in the other domain stays empty while the profile is
    provably live.
    """
    cp = ctx.client("customer-profiles")
    token = ctx.unique_name("sim2real-behav-cp-tok-")
    left = _make_domain(ctx)
    right = _make_domain(ctx)
    assert left != right, f"the two domains collided on {left!r}"
    account = _synthetic_account(token, "iso")

    left_id = cp.create_profile(DomainName=left, AccountNumber=account)["ProfileId"]
    _poll(
        lambda: _search_all(cp, left, "_account", account),
        lambda got: len(got) == 1,
        timeout_s=60.0, interval_s=2.0, description="the profile is indexed in the first domain",
    )

    leaked = _search_all(cp, right, "_account", account)
    assert leaked == [], (
        f"searching {account!r} in the OTHER domain {right!r} returned {leaked!r}; profiles are "
        f"scoped to the domain they were created in"
    )

    right_id = cp.create_profile(DomainName=right, AccountNumber=account)["ProfileId"]
    assert right_id != left_id, (
        f"the same AccountNumber in a second domain reused ProfileId {left_id!r}"
    )
    both = _poll(
        lambda: (_search_all(cp, left, "_account", account),
                 _search_all(cp, right, "_account", account)),
        lambda got: (len(got[0]), len(got[1])) == (1, 1),
        timeout_s=60.0, interval_s=2.0, description="each domain holds exactly one profile",
    )
    assert [i["ProfileId"] for i in both[0]] == [left_id], (
        f"the first domain now reports {[i['ProfileId'] for i in both[0]]!r}, expected only "
        f"{left_id!r}"
    )
    assert [i["ProfileId"] for i in both[1]] == [right_id], (
        f"the second domain now reports {[i['ProfileId'] for i in both[1]]!r}, expected only "
        f"{right_id!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
