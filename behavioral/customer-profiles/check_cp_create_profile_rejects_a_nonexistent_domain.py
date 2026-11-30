"""cp-create-profile-rejects-a-nonexistent-domain."""

from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cp-create-profile-rejects-a-nonexistent-domain"
GROUP = "profile-rejection"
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


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """CreateProfile against a nonexistent domain raises ResourceNotFoundException with the exact
    message and creates no domain, while the identical call against a live domain succeeds.
    """
    cp = ctx.client("customer-profiles")
    token = ctx.unique_name("sim2real-behav-cp-tok-")
    domain = _make_domain(ctx)
    account = _synthetic_account(token, "nodom")

    # Positive control: the identical call against a live domain.
    profile_id = cp.create_profile(DomainName=domain, AccountNumber=account)["ProfileId"]
    control = _poll(
        lambda: _search_all(cp, domain, "_account", account),
        lambda got: len(got) == 1,
        timeout_s=60.0, interval_s=2.0, description="the control profile is indexed",
    )
    assert control[0]["ProfileId"] == profile_id, (
        f"the control found {control[0]['ProfileId']!r}, expected {profile_id!r}"
    )

    # Break exactly one thing: the domain does not exist.
    missing = ctx.unique_name("sim2real-behav-cp-absent-")
    code, message = _error(lambda: cp.create_profile(DomainName=missing, AccountNumber=account))
    expected_message = f"DomainName {missing} is not found in account {ctx.account}"
    assert (code, message) == ("ResourceNotFoundException", expected_message), (
        f"CreateProfile into the absent domain {missing!r} raised ({code!r}, {message!r}), "
        f"expected ('ResourceNotFoundException', {expected_message!r})"
    )

    code, message = _error(lambda: cp.get_domain(DomainName=missing))
    expected_message = f"Domain {missing} is not found"
    assert (code, message) == ("ResourceNotFoundException", expected_message), (
        f"GetDomain on {missing!r} raised ({code!r}, {message!r}), expected "
        f"('ResourceNotFoundException', {expected_message!r}) — the rejected CreateProfile "
        f"created the domain implicitly"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
