"""ipset-update-oversized-address-list-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ipset-update-oversized-address-list-rejected"
GROUP = "limits"
SERVICES = ["wafv2"]

SCOPE = "REGIONAL"
# Well past the documented default per-set address limit, without probing where the limit sits.
OVERSIZED = 20_000
# The refusal names the exceeded limit; the apostrophe is U+2019.
LIMIT_MESSAGE = (
    "AWS WAF couldn’t perform the operation because you exceeded your resource limit "
    "NUM_IP_ADDRESS_IN_IPSET"
)
# Create, Put and Update calls are limited to one request per second per account.
_PACED = ("WAFUnavailableEntityException", "ThrottlingException")


def _hosts(count: int, second_octet: int = 0) -> list[str]:
    """``count`` distinct /32 host addresses inside 10.<second_octet>.0.0/16 and upward."""
    return [f"10.{second_octet + i // 65536}.{(i // 256) % 256}.{i % 256}/32"
            for i in range(count)]


def _paced(fn):
    """Call ``fn``, backing off on write pacing or entity resolution at most eight times."""
    delay = 1.0
    for attempt in range(8):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _PACED or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _refused(fn) -> tuple[str, str]:
    """(code, message) AWS refused ``fn`` with; an accepted call fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the oversized update was accepted: {got!r}")


def _swallow_missing(undo, *missing: str):
    def wrapped() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return wrapped


def _read(waf, name: str, set_id: str) -> tuple[set[str], int, str]:
    got = waf.get_ip_set(Name=name, Scope=SCOPE, Id=set_id)
    addresses = got["IPSet"]["Addresses"]
    return set(addresses), len(addresses), got["LockToken"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A single UpdateIPSet stores more than 1,000 addresses; an address list far above the per-set
    limit is refused with WAFLimitsExceededException, leaving the set and its lock token as they were.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/limits.html
    """
    waf = ctx.client("wafv2")
    name = ctx.unique_name("sim2real-ipsize-")

    summary = _paced(lambda: waf.create_ip_set(
        Name=name, Scope=SCOPE, IPAddressVersion="IPV4", Addresses=["198.51.100.0/24"],
        Description="sim2real oversized address list", Tags=[{"Key": "sim2real", "Value": CHECK}],
    ))["Summary"]
    set_id = summary["Id"]

    def _delete() -> None:
        token = waf.get_ip_set(Name=name, Scope=SCOPE, Id=set_id)["LockToken"]
        _paced(lambda: waf.delete_ip_set(Name=name, Scope=SCOPE, Id=set_id, LockToken=token))

    ctx.on_cleanup(_swallow_missing(_delete, "WAFNonexistentItemException"))

    first = _hosts(1_001)
    created_token = summary["LockToken"]
    _paced(lambda: waf.update_ip_set(
        Name=name, Scope=SCOPE, Id=set_id, Addresses=first, LockToken=created_token))
    stored, count, token = _read(waf, name, set_id)
    assert count == len(first) and stored == set(first), (
        f"one update of {len(first)} addresses left GetIPSet holding {count} "
        f"({len(stored ^ set(first))} differ from what was written)"
    )

    held = token
    code, message = _refused(lambda: _paced(lambda: waf.update_ip_set(
        Name=name, Scope=SCOPE, Id=set_id, Addresses=_hosts(OVERSIZED), LockToken=held)))
    assert (code, message) == ("WAFLimitsExceededException", LIMIT_MESSAGE), (
        f"an update of {OVERSIZED} addresses answered {(code, message)!r}"
    )

    stored, count, token = _read(waf, name, set_id)
    assert count == len(first) and stored == set(first), (
        f"the refused update changed the set: GetIPSet now holds {count} addresses"
    )
    assert token == held, "the refused update replaced the set's lock token"

    # The token the refusal left in place still writes a set below the limit.
    second = _hosts(2_000, second_octet=64)
    _paced(lambda: waf.update_ip_set(
        Name=name, Scope=SCOPE, Id=set_id, Addresses=second, LockToken=held))
    stored, count, token = _read(waf, name, set_id)
    assert count == len(second) and stored == set(second), (
        f"an update of {len(second)} addresses after the refusal left GetIPSet holding {count} "
        f"({len(stored ^ set(second))} differ from what was written)"
    )
    assert token != held, "the accepted update kept the previous lock token"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
