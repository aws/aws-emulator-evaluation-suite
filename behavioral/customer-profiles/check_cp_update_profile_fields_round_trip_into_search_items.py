"""cp-update-profile-fields-round-trip-into-search-items."""

from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cp-update-profile-fields-round-trip-into-search-items"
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
    """UpdateProfile's new fields appear on the SEARCH item, and a field never set stays off it.

    There is no GetProfile; SearchProfiles is the only read, crossing two operations.
    """
    cp = ctx.client("customer-profiles")
    token = ctx.unique_name("sim2real-behav-cp-tok-")
    domain = _make_domain(ctx)
    account = _synthetic_account(token, "upd")

    profile_id = cp.create_profile(DomainName=domain, AccountNumber=account)["ProfileId"]
    _poll(
        lambda: _search_all(cp, domain, "_account", account),
        lambda got: len(got) == 1,
        timeout_s=60.0, interval_s=2.0, description="the profile is indexed",
    )

    echoed = cp.update_profile(
        DomainName=domain, ProfileId=profile_id, FirstName="Ada", LastName="Lovelace",
        Attributes={"tier": "gold", "seg": "b2b"},
    )
    assert echoed["ProfileId"] == profile_id, (
        f"UpdateProfile echoed ProfileId {echoed['ProfileId']!r}, expected {profile_id!r}"
    )

    item = _poll(
        lambda: (_search_all(cp, domain, "_profileId", profile_id) or [{}])[0],
        lambda got: got.get("FirstName") == "Ada",
        timeout_s=60.0, interval_s=2.0, description="the update is visible to search",
    )
    assert item["FirstName"] == "Ada", f"FirstName reads {item.get('FirstName')!r}, expected 'Ada'"
    assert item["LastName"] == "Lovelace", (
        f"LastName reads {item.get('LastName')!r}, expected 'Lovelace'"
    )
    assert item["Attributes"] == {"tier": "gold", "seg": "b2b"}, (
        f"Attributes reads {item.get('Attributes')!r}, expected both custom keys"
    )
    assert item["AccountNumber"] == account, (
        f"the update dropped AccountNumber: it reads {item.get('AccountNumber')!r}, expected "
        f"{account!r}"
    )
    assert "PartyType" not in item, (
        f"PartyType reads {item.get('PartyType')!r} on a profile that never set it; real AWS "
        f"omits the key"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
