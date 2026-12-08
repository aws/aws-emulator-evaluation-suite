"""profile-attribute-values-are-scoped-to-their-own-domain."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "profile-attribute-values-are-scoped-to-their-own-domain"
GROUP = "data-plane"
SERVICES = ["customer-profiles"]

# Reads of the other domain after the home domain has converged; each must hold only its own value.
_HOLD_READS = 8


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless the code means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _values(cp, domain, attribute):
    resp = cp.list_profile_attribute_values(DomainName=domain, AttributeName=attribute)
    assert resp["DomainName"] == domain, f"the answer names domain {resp.get('DomainName')!r}"
    assert resp["AttributeName"] == attribute, f"the answer names {resp.get('AttributeName')!r}"
    return [item["Value"] for item in resp.get("Items", [])]


def _await_values(ctx, cp, domain, attribute, want):
    """Poll until the domain's distinct values for ``attribute`` are exactly ``want``."""
    deadline = time.monotonic() + max(30.0, min(150.0, ctx.time_left() - 60))
    pause = 1.0
    while True:
        seen = _values(cp, domain, attribute)
        if set(seen) == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{attribute} values in {domain} never became {sorted(want)}: {seen!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListProfileAttributeValues lists each distinct value of a domain's own profiles once and never a
    value that only another domain's profiles hold, including a value added after the first read.
    """
    cp = ctx.client("customer-profiles")
    home = ctx.unique_name("sim2real-behav-cpav-")
    other = ctx.unique_name("sim2real-behav-cpav-")
    for domain in (home, other):
        cp.create_domain(
            DomainName=domain, DefaultExpirationDays=3,
            Tags={"sim2real": "profile-attribute-values-scope"},
        )
        ctx.on_cleanup(_teardown(lambda d=domain: cp.delete_domain(DomainName=d), "ResourceNotFoundException"))

    for first, last in (("Jane", "Doe"), ("John", "Doe")):
        cp.create_profile(DomainName=home, FirstName=first, LastName=last, Address={"City": "Tacoma"})
    cp.create_profile(DomainName=other, FirstName="Mary", LastName="Major", Address={"City": "Spokane"})

    home_cities = _await_values(ctx, cp, home, "Address.City", {"Tacoma"})
    assert home_cities == ["Tacoma"], f"a value two profiles share was not listed once: {home_cities!r}"
    _await_values(ctx, cp, other, "Address.City", {"Spokane"})
    home_last = _await_values(ctx, cp, home, "LastName", {"Doe"})
    assert home_last == ["Doe"], f"LastName values of the domain were {home_last!r}"

    cp.create_profile(DomainName=home, FirstName="Richard", LastName="Roe", Address={"City": "Olympia"})
    grown = _await_values(ctx, cp, home, "Address.City", {"Tacoma", "Olympia"})
    assert sorted(grown) == ["Olympia", "Tacoma"], f"home cities after a third profile: {grown!r}"

    for read in range(1, _HOLD_READS + 1):
        still_other = _values(cp, other, "Address.City")
        assert still_other == ["Spokane"], (
            f"read {read} of {_HOLD_READS}: the other domain's cities changed when only the home domain "
            f"gained profiles: {still_other!r}"
        )
        if read < _HOLD_READS:
            time.sleep(3)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
