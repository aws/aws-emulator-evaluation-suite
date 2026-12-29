"""ipset-update-replaces-up-to-ten-thousand-addresses."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ipset-update-replaces-up-to-ten-thousand-addresses"
GROUP = "limits"
SERVICES = ["wafv2"]

_SCOPE = "REGIONAL"
# The regional IP set holds at most 10,000 addresses: a fixed quota that can't be changed in any account
# (https://docs.aws.amazon.com/waf/latest/developerguide/limits.html; service quota L-B24834C1, not adjustable).
_SET_LIMIT = 10_000
# Past the 1,000 addresses one WAF Classic request could insert.
_PAST_CLASSIC_BATCH = 1_001
_OVER_LIMIT = "AWS WAF couldn’t perform the operation because you exceeded your resource limit NUM_IP_ADDRESS_IN_IPSET"


def _host_cidrs(count: int) -> list[str]:
    """``count`` distinct single-host /32 networks counted upward from 10.0.0.0."""
    return [f"10.{n >> 16}.{(n >> 8) & 255}.{n & 255}/32" for n in range(count)]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an accepted call fails the check."""
    try:
        answered = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was accepted, answering {sorted(answered)!r}")


def _read_at(waf, name: str, set_id: str, token: str, budget_s: float) -> dict:
    """GetIPSet once it reports ``token``, the lock token the last accepted write returned."""
    deadline = time.monotonic() + budget_s
    while True:
        got = waf.get_ip_set(Name=name, Scope=_SCOPE, Id=set_id)
        if got["LockToken"] == token:
            return got["IPSet"]
        if time.monotonic() > deadline:
            raise AssertionError(f"GetIPSet never reported the lock token of the last write in {budget_s}s")
        time.sleep(1.0)


def _delete_set(waf, name: str, set_id: str) -> None:
    """Delete the set with its current lock token; gone already counts as deleted."""
    for attempt in range(5):
        try:
            token = waf.get_ip_set(Name=name, Scope=_SCOPE, Id=set_id)["LockToken"]
            waf.delete_ip_set(Name=name, Scope=_SCOPE, Id=set_id, LockToken=token)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "WAFNonexistentItemException":
                return
            if code != "WAFOptimisticLockException" or attempt == 4:
                raise
        time.sleep(2 ** attempt)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateIPSet replaces a regional set with 1,001 and then 10,000 addresses in one request each,
    but refuses 10,001 with the set limit's code, leaving the 10,000 stored and the lock token as is.

    Reference: https://docs.aws.amazon.com/waf/latest/APIReference/API_UpdateIPSet.html
    Reference: https://docs.aws.amazon.com/general/latest/gr/waf.html
    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/limits.html
    """
    waf = ctx.client("wafv2")
    name = ctx.unique_name("sim2real-ipcap-")
    left = ctx.time_left()
    budget = 60.0 if left is None else max(5.0, min(60.0, left / 4))

    made = waf.create_ip_set(
        Name=name, Scope=_SCOPE, IPAddressVersion="IPV4", Addresses=_host_cidrs(1),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    ctx.on_cleanup(lambda i=made["Id"]: _delete_set(waf, name, i))
    set_id, token = made["Id"], made["LockToken"]
    assert isinstance(set_id, str) and set_id and isinstance(token, str) and token, (
        f"CreateIPSet answered Id {set_id!r} and LockToken {token!r}"
    )

    for count in (_PAST_CLASSIC_BATCH, _SET_LIMIT):
        sent = _host_cidrs(count)
        token = waf.update_ip_set(
            Name=name, Scope=_SCOPE, Id=set_id, Addresses=sent, LockToken=token
        )["NextLockToken"]
        stored = _read_at(waf, name, set_id, token, budget)["Addresses"]
        assert len(stored) == count and set(stored) == set(sent), (
            f"after an update with {count} addresses the set holds {len(stored)}, "
            f"{len(set(sent) - set(stored))} of those sent missing"
        )

    held = token
    got = _refusal(lambda: waf.update_ip_set(
        Name=name, Scope=_SCOPE, Id=set_id, Addresses=_host_cidrs(_SET_LIMIT + 1), LockToken=held
    ))
    assert got == ("WAFLimitsExceededException", _OVER_LIMIT), (
        f"UpdateIPSet with {_SET_LIMIT + 1} addresses answered {got!r}"
    )

    after = waf.get_ip_set(Name=name, Scope=_SCOPE, Id=set_id)
    kept = after["IPSet"]["Addresses"]
    assert after["LockToken"] == held, "the refused update replaced the set's lock token"
    assert len(kept) == _SET_LIMIT and set(kept) == set(_host_cidrs(_SET_LIMIT)), (
        f"after the refused update the set holds {len(kept)} addresses, not the {_SET_LIMIT} stored before"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
