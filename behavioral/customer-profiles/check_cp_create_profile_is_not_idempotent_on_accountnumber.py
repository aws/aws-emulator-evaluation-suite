"""cp-create-profile-is-not-idempotent-on-accountnumber."""

from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cp-create-profile-is-not-idempotent-on-accountnumber"
GROUP = "profile-search"
SERVICES = ["customer-profiles"]


def _make_domain(ctx, **kw) -> str:
    """A fresh domain under ctx.unique_name, with its delete registered immediately."""
    cp = ctx.client("customer-profiles")
    name = ctx.unique_name("sim2real-behav-cp-")
    kw.setdefault("DefaultExpirationDays", 366)
    kw.setdefault("Tags", {"sim2real:managed": "true"})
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
    """Two CreateProfile calls with the same AccountNumber mint two distinct profiles, and the
    _account search returns both: AccountNumber is not a key, so CreateProfile is never an
    upsert and a caller must search before creating to avoid duplicates.
    """
    cp = ctx.client("customer-profiles")
    token = ctx.unique_name("sim2real-behav-cp-tok-")
    domain = _make_domain(ctx)
    account = _synthetic_account(token, "dup")

    first = cp.create_profile(DomainName=domain, AccountNumber=account)["ProfileId"]
    second = cp.create_profile(DomainName=domain, AccountNumber=account)["ProfileId"]
    assert first != second, (
        f"both CreateProfile calls returned ProfileId {first!r}; real AWS mints a new profile "
        f"per call and does not treat AccountNumber as a key"
    )

    items = _poll(
        lambda: _search_all(cp, domain, "_account", account),
        lambda got: len(got) == 2,
        timeout_s=60.0, interval_s=2.0,
        description=f"both profiles are findable by _account={account}",
    )
    assert len(items) == 2, f"_account={account!r} returned {len(items)} items: {items!r}"
    assert {i["ProfileId"] for i in items} == {first, second}, (
        f"_account search found {sorted(i['ProfileId'] for i in items)!r}, expected "
        f"{sorted([first, second])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
