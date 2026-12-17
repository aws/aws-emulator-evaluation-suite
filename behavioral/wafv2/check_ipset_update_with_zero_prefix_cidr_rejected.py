"""ipset-update-with-zero-prefix-cidr-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ipset-update-with-zero-prefix-cidr-rejected"
GROUP = "ip-sets"
SERVICES = ["wafv2"]

_SCOPE = "REGIONAL"
_SEED = ["198.51.100.0/24"]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises naming the result."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _drop_ip_set(wafv2, name: str, set_id: str) -> None:
    """Delete the IP set with a fresh lock token; gone already counts as deleted."""
    for _ in range(3):
        try:
            token = wafv2.get_ip_set(Name=name, Scope=_SCOPE, Id=set_id)["LockToken"]
            wafv2.delete_ip_set(Name=name, Scope=_SCOPE, Id=set_id, LockToken=token)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "WAFNonexistentItemException":
                return
            if code != "WAFOptimisticLockException":
                raise
    raise AssertionError(f"IP set {name!r} kept changing its lock token during delete")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """UpdateIPSet refuses a /0 range and leaves the addresses and lock token as they were,
    while the /8 range on the same address replaces the whole address list.
    """
    wafv2 = ctx.client("wafv2")
    name = ctx.unique_name("sim2real-ipzero-")

    created = wafv2.create_ip_set(
        Name=name, Scope=_SCOPE, IPAddressVersion="IPV4", Addresses=_SEED,
        Description="sim2real zero prefix update", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    set_id = created["Id"]
    ctx.on_cleanup(lambda: _drop_ip_set(wafv2, name, set_id))

    before = wafv2.get_ip_set(Name=name, Scope=_SCOPE, Id=set_id)
    assert before["IPSet"]["Addresses"] == _SEED, (
        f"new IP set holds {before['IPSet']['Addresses']!r}, expected {_SEED!r}"
    )
    token = before["LockToken"]

    got = _refusal(lambda: wafv2.update_ip_set(
        Name=name, Scope=_SCOPE, Id=set_id, Addresses=["0.0.0.0/0"], LockToken=token,
    ))
    assert got == ("WAFInvalidParameterException", (
        "Error reason: The parameter contains formatting that is not valid., "
        "field: IP_ADDRESS, parameter: 0.0.0.0/0"
    )), (
        f"updating to 0.0.0.0/0 answered {got!r}"
    )

    after = wafv2.get_ip_set(Name=name, Scope=_SCOPE, Id=set_id)
    assert after["IPSet"]["Addresses"] == _SEED, (
        f"the refused update changed the addresses to {after['IPSet']['Addresses']!r}"
    )
    assert after["LockToken"] == token, "the refused update advanced the lock token"

    neighbour = ["0.0.0.0/8"]
    nxt = wafv2.update_ip_set(
        Name=name, Scope=_SCOPE, Id=set_id, Addresses=neighbour, LockToken=token,
    )["NextLockToken"]
    assert nxt != token, "an accepted update must hand back a new lock token"

    final = wafv2.get_ip_set(Name=name, Scope=_SCOPE, Id=set_id)
    assert final["IPSet"]["Addresses"] == neighbour, (
        f"after the /8 update the set holds {final['IPSet']['Addresses']!r}, "
        f"expected only {neighbour!r}"
    )
    assert final["LockToken"] == nxt, "GetIPSet must return the token the update handed back"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
