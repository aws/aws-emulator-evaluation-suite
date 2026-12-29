"""ipset-ipv4-set-refuses-an-ipv6-address-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ipset-ipv4-set-refuses-an-ipv6-address-rejected"
GROUP = "ip-address-version"
SERVICES = ["wafv2"]

_SCOPE = "REGIONAL"
_STORED = ["192.0.2.0/24", "198.51.100.7/32"]
_REPLACEMENT = ["203.0.113.0/25", "198.51.100.9/32"]
_V6 = "2001:db8:4a00::/48"
_EXPECTED_CODE = "WAFInvalidParameterException"
_FORMAT_REASON = "Error reason: The parameter contains formatting that is not valid., field: IP_ADDRESS"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an accepted call fails the check."""
    try:
        answered = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"UpdateIPSet accepted the update, answering {sorted(answered)!r}")


def _read_at(waf, name: str, set_id: str, token: str, budget_s: float) -> list[str]:
    """The set's addresses once GetIPSet reports ``token``, the last accepted write's lock token."""
    deadline = time.monotonic() + budget_s
    while True:
        got = waf.get_ip_set(Name=name, Scope=_SCOPE, Id=set_id)
        if got["LockToken"] == token:
            return got["IPSet"]["Addresses"]
        if time.monotonic() > deadline:
            raise AssertionError(f"GetIPSet did not report the last accepted lock token within {budget_s}s")
        time.sleep(1.0)


def _remove(waf, name: str, set_id: str) -> None:
    """Delete the set under its current lock token; an already-absent set counts as removed."""
    for attempt in range(5):
        try:
            lock = waf.get_ip_set(Name=name, Scope=_SCOPE, Id=set_id)["LockToken"]
            waf.delete_ip_set(Name=name, Scope=_SCOPE, Id=set_id, LockToken=lock)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "WAFNonexistentItemException":
                return
            if code != "WAFOptimisticLockException" or attempt == 4:
                raise
        time.sleep(2 ** attempt)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An IPV4 IP set refuses UpdateIPSet with WAFInvalidParameterException when the list holds an
    IPv6 CIDR, alone or beside IPv4 ones, keeping its addresses and lock token; IPv4 alone is stored.

    Reference: https://docs.aws.amazon.com/waf/latest/APIReference/API_UpdateIPSet.html
    Reference: https://docs.aws.amazon.com/waf/latest/APIReference/API_IPSet.html
    """
    waf = ctx.client("wafv2")
    name = ctx.unique_name("sim2real-ipver-")
    left = ctx.time_left()
    budget = 60.0 if left is None else max(5.0, min(60.0, left / 4))

    made = waf.create_ip_set(
        Name=name, Scope=_SCOPE, IPAddressVersion="IPV4", Addresses=list(_STORED),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    ctx.on_cleanup(lambda i=made["Id"]: _remove(waf, name, i))
    set_id, held = made["Id"], made["LockToken"]
    assert sorted(_read_at(waf, name, set_id, held, budget)) == sorted(_STORED), (
        "the new IPV4 set does not hold the addresses it was created with"
    )

    for label, addresses in (("an IPv6 CIDR alone", [_V6]), ("an IPv6 CIDR beside IPv4 ones", [*_REPLACEMENT, _V6])):
        got = _refusal(lambda a=addresses: waf.update_ip_set(
            Name=name, Scope=_SCOPE, Id=set_id, Addresses=a, LockToken=held
        ))
        assert got == (_EXPECTED_CODE, f"{_FORMAT_REASON}, parameter: {_V6}"), (
            f"UpdateIPSet of an IPV4 set with {label} answered {got!r}"
        )
        after = waf.get_ip_set(Name=name, Scope=_SCOPE, Id=set_id)
        assert after["LockToken"] == held, f"the refused update with {label} replaced the lock token"
        assert after["IPSet"]["IPAddressVersion"] == "IPV4", (
            f"after the refused update with {label} the set reads as {after['IPSet']['IPAddressVersion']!r}"
        )
        assert sorted(after["IPSet"]["Addresses"]) == sorted(_STORED), (
            f"after the refused update with {label} the set holds {len(after['IPSet']['Addresses'])} "
            f"addresses, not the {len(_STORED)} it was created with"
        )

    token = waf.update_ip_set(
        Name=name, Scope=_SCOPE, Id=set_id, Addresses=list(_REPLACEMENT), LockToken=held
    )["NextLockToken"]
    assert token != held, "the accepted IPv4 update returned the lock token it was sent"
    stored = _read_at(waf, name, set_id, token, budget)
    assert sorted(stored) == sorted(_REPLACEMENT), (
        f"the IPv4-only update left {stored!r}, not {sorted(_REPLACEMENT)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
