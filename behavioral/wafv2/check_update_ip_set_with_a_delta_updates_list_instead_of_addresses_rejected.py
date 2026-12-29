"""update-ip-set-with-a-delta-updates-list-instead-of-addresses-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-ip-set-with-a-delta-updates-list-instead-of-addresses-rejected"
GROUP = "ip-sets"
SERVICES = ["wafv2"]

_SCOPE = "REGIONAL"
_START = ["192.0.2.0/24"]
_ADDED = "198.51.100.0/24"


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` meets; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted, expected a refusal: {answer!r}")


def _drop(wafv2, name: str, set_id: str) -> None:
    """Delete one IP set with a fresh lock token; one already gone counts as deleted."""
    for _ in range(4):
        try:
            lock = wafv2.get_ip_set(Name=name, Scope=_SCOPE, Id=set_id)["LockToken"]
            wafv2.delete_ip_set(Name=name, Scope=_SCOPE, Id=set_id, LockToken=lock)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "WAFNonexistentItemException":
                return
            if code != "WAFOptimisticLockException":
                raise
    raise AssertionError(f"IP set {name!r} kept changing its lock token while deleting")


def _send_body(wafv2, body: dict):
    """UpdateIPSet with ``body`` as the exact JSON document on the wire."""
    def replace(params, **_):
        params["body"] = json.dumps(body).encode()

    wafv2.meta.events.register("before-call.wafv2.UpdateIPSet", replace, unique_id=CHECK)
    try:
        return wafv2.update_ip_set(
            Name=body["Name"], Scope=body["Scope"], Id=body["Id"], Addresses=[],
            LockToken=body["LockToken"],
        )
    finally:
        wafv2.meta.events.unregister("before-call.wafv2.UpdateIPSet", unique_id=CHECK)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """UpdateIPSet takes the whole address list: an INSERT delta in Updates with no Addresses is
    refused, the set and its lock token stay as they were, and the full list then replaces it.

    Reference: https://docs.aws.amazon.com/waf/latest/APIReference/API_UpdateIPSet.html
    """
    wafv2 = ctx.client("wafv2")
    name = ctx.unique_name("sim2real-ipdelta-")
    set_id = wafv2.create_ip_set(
        Name=name, Scope=_SCOPE, IPAddressVersion="IPV4", Addresses=_START,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]["Id"]
    ctx.on_cleanup(lambda: _drop(wafv2, name, set_id))

    lock = wafv2.get_ip_set(Name=name, Scope=_SCOPE, Id=set_id)["LockToken"]
    delta = {
        "Name": name, "Scope": _SCOPE, "Id": set_id, "LockToken": lock,
        "Updates": [{"Action": "INSERT", "IPSetDescriptor": {"Type": "IPV4", "Value": _ADDED}}],
    }
    got = _refused(lambda: _send_body(wafv2, delta))
    expected = (
        "ValidationException",
        "1 validation error detected: Value null at 'addresses' failed to satisfy constraint: "
        "Member must not be null",
    )
    assert got == expected, f"the Updates delta answered {got!r}, expected {expected!r}"

    after = wafv2.get_ip_set(Name=name, Scope=_SCOPE, Id=set_id)
    assert after["IPSet"]["Addresses"] == _START, (
        f"the refused delta changed the addresses to {after['IPSet']['Addresses']!r}"
    )
    assert after["LockToken"] == lock, "the refused delta advanced the lock token"

    full = {"Name": name, "Scope": _SCOPE, "Id": set_id, "LockToken": lock,
            "Addresses": _START + [_ADDED]}
    nxt = _send_body(wafv2, full)["NextLockToken"]
    assert nxt != lock, "the accepted update handed back the lock token it was given"

    final = wafv2.get_ip_set(Name=name, Scope=_SCOPE, Id=set_id)
    assert sorted(final["IPSet"]["Addresses"]) == sorted(_START + [_ADDED]), (
        f"after the full-list update the set holds {final['IPSet']['Addresses']!r}"
    )
    assert final["LockToken"] == nxt, "GetIPSet does not return the token the update handed back"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
