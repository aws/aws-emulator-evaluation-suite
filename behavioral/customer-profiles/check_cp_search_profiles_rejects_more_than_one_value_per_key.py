"""cp-search-profiles-rejects-more-than-one-value-per-key."""

from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cp-search-profiles-rejects-more-than-one-value-per-key"
GROUP = "profile-search-rejection"
SERVICES = ["customer-profiles"]


def _make_domain(ctx) -> str:
    """A fresh domain under ctx.unique_name, with its delete registered immediately."""
    cp = ctx.client("customer-profiles")
    name = ctx.unique_name("sim2real-behav-cp-")
    cp.create_domain(DomainName=name, DefaultExpirationDays=366, Tags={"sim2real": CHECK})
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


def _client_error(fn) -> dict:
    """The AWS error response fn() raises.

    Raises when the call SUCCEEDS instead of returning a falsy sentinel.
    """
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"the call succeeded and returned {result!r}; real AWS rejects it")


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
    """SearchProfiles accepts exactly one value per key name; three values is still
    BadRequestException with the count in the message reflecting the actual list length, not
    pinned to two, while one value still finds the profile.
    """
    cp = ctx.client("customer-profiles")
    token = ctx.unique_name("sim2real-behav-cp-tok-")
    domain = _make_domain(ctx)
    account = _synthetic_account(token, "vals")
    second = _synthetic_account(token, "vals2")
    third = _synthetic_account(token, "vals3")

    cp.create_profile(DomainName=domain, AccountNumber=account)
    control = _poll(
        lambda: _search_all(cp, domain, "_account", account),
        lambda got: len(got) == 1,
        timeout_s=60.0, interval_s=2.0,
        description="the POSITIVE CONTROL: one value finds the profile",
    )
    assert len(control) == 1, f"the single-value control returned {control!r}"

    # Break exactly one thing: three elements in Values instead of one.
    error = _client_error(lambda: cp.search_profiles(
        DomainName=domain, KeyName="_account", Values=[account, second, third]))
    assert error.get("Code") == "BadRequestException", (
        f"three values for one key raised {error.get('Code')!r}; real AWS accepts exactly one "
        f"value per key name and rejects the rest with BadRequestException"
    )
    expected_message = "Expected 1 values for key name _account but got 3"
    assert error.get("Message") == expected_message, (
        f"expected the message {expected_message!r}, got {error.get('Message')!r}"
    )

    still = _search_all(cp, domain, "_account", account)
    assert len(still) == 1, (
        f"the control search now returns {len(still)} items ({still!r}) after the rejected call"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
