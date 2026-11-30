"""cp-search-profiles-rejects-a-raw-field-name-as-keyname."""

from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cp-search-profiles-rejects-a-raw-field-name-as-keyname"
GROUP = "profile-search-rejection"
SERVICES = ["customer-profiles"]


def _make_domain(ctx, **kw) -> str:
    """A fresh domain under ctx.unique_name, with its delete registered immediately."""
    cp = ctx.client("customer-profiles")
    name = ctx.unique_name("sim2real-behav-cp-")
    kw.setdefault("DefaultExpirationDays", 366)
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


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises.

    Raises when the call SUCCEEDS instead of returning a falsy sentinel.
    """
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")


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


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """SearchProfiles with KeyName='AccountNumber' raises ResourceNotFoundException with the exact
    message AWS returns, rather than an empty result, while the same search through _account
    finds the profile — so 'no results' and 'wrong key' stay distinguishable.
    """
    cp = ctx.client("customer-profiles")
    token = ctx.unique_name("sim2real-behav-cp-tok-")
    domain = _make_domain(ctx)
    account = _synthetic_account(token, "keyname")

    profile_id = cp.create_profile(DomainName=domain, AccountNumber=account)["ProfileId"]
    control = _poll(
        lambda: _search_all(cp, domain, "_account", account),
        lambda got: len(got) == 1,
        timeout_s=60.0, interval_s=2.0,
        description="the POSITIVE CONTROL: the profile is findable through _account",
    )
    assert control[0]["ProfileId"] == profile_id, (
        f"the positive control found {control[0]['ProfileId']!r}, expected {profile_id!r}"
    )

    # Break exactly one thing: the predefined key becomes the raw field name.
    code, message = _error(lambda: cp.search_profiles(
        DomainName=domain, KeyName="AccountNumber", Values=[account]))
    assert code == "ResourceNotFoundException", (
        f"KeyName='AccountNumber' raised {code!r}; real AWS raises ResourceNotFoundException "
        f"because AccountNumber is the FIELD name and _account is the predefined search key"
    )
    assert message == "KeyName AccountNumber is not defined in the domain", (
        f"the message was {message!r}; real AWS names the rejected key verbatim"
    )

    still_there = _search_all(cp, domain, "_account", account)
    assert len(still_there) == 1, (
        f"the control search now returns {len(still_there)} items ({still_there!r}); the rejected "
        f"call must have had no effect on the index"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
