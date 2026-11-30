"""cp-delete-profile-removes-it-from-the-search-index."""

from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cp-delete-profile-removes-it-from-the-search-index"
GROUP = "profile-search"
SERVICES = ["customer-profiles"]


def _make_domain(ctx, **kw) -> str:
    """A fresh domain under ctx.unique_name, with its delete registered immediately."""
    cp = ctx.client("customer-profiles")
    name = ctx.unique_name("sim2real-behav-cp-")
    kw.setdefault("DefaultExpirationDays", 366)
    tags_kw = kw.pop("Tags", {"sim2real-check": CHECK})
    cp.create_domain(DomainName=name, Tags=tags_kw, **kw)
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
    """DeleteProfile makes one account unfindable through SearchProfiles while a sibling profile
    in the same domain stays findable, proving the index updated rather than merely being empty.
    """
    cp = ctx.client("customer-profiles")
    token = ctx.unique_name("sim2real-behav-cp-tok-")
    domain = _make_domain(ctx)
    doomed = _synthetic_account(token, "doomed")
    control = _synthetic_account(token, "control")

    doomed_id = cp.create_profile(DomainName=domain, AccountNumber=doomed)["ProfileId"]
    control_id = cp.create_profile(DomainName=domain, AccountNumber=control)["ProfileId"]
    _poll(
        lambda: (len(_search_all(cp, domain, "_account", doomed)),
                 len(_search_all(cp, domain, "_account", control))),
        lambda got: got == (1, 1),
        timeout_s=60.0, interval_s=2.0, description="both profiles are indexed",
    )

    cp.delete_profile(DomainName=domain, ProfileId=doomed_id)

    gone = _poll(
        lambda: _search_all(cp, domain, "_account", doomed),
        lambda got: got == [],
        timeout_s=60.0, interval_s=2.0,
        description=f"the deleted profile is no longer findable by _account={doomed}",
    )
    assert gone == [], f"_account={doomed!r} still returns {gone!r} after DeleteProfile"

    survivors = _search_all(cp, domain, "_account", control)
    assert len(survivors) == 1, (
        f"the DIFFERENTIAL BARRIER failed: the untouched sibling profile returns "
        f"{len(survivors)} items ({survivors!r}), so the empty result above proves nothing"
    )
    assert survivors[0]["ProfileId"] == control_id, (
        f"the surviving profile is {survivors[0]['ProfileId']!r}, expected {control_id!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
