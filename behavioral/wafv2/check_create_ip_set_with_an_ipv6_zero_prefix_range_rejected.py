"""create-ip-set-with-an-ipv6-zero-prefix-range-rejected."""
from __future__ import annotations

import ipaddress

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-ip-set-with-an-ipv6-zero-prefix-range-rejected"
GROUP = "ip-sets"
SERVICES = ["wafv2"]

_SCOPE = "REGIONAL"
_WHOLE_SPACE = "::/0"
_NARROWER = "::/8"


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` meets; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted, expected a refusal: {answer!r}")


def _ids_named(wafv2, name: str) -> list[str]:
    """Ids of every REGIONAL IP set called ``name``, across all pages."""
    ids, marker = [], None
    while True:
        page = wafv2.list_ip_sets(Scope=_SCOPE, Limit=100, **({"NextMarker": marker} if marker else {}))
        ids += [s["Id"] for s in page.get("IPSets", []) if s["Name"] == name]
        marker = page.get("NextMarker")
        if not marker or not page.get("IPSets"):
            return ids


def _remove_named(wafv2, name: str) -> None:
    """Delete every IP set called ``name``; one already gone counts as deleted."""
    for set_id in _ids_named(wafv2, name):
        for _ in range(4):
            try:
                lock = wafv2.get_ip_set(Name=name, Scope=_SCOPE, Id=set_id)["LockToken"]
                wafv2.delete_ip_set(Name=name, Scope=_SCOPE, Id=set_id, LockToken=lock)
                break
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "WAFNonexistentItemException":
                    break
                if code != "WAFOptimisticLockException":
                    raise
        else:
            raise AssertionError(f"IP set {name!r} kept changing its lock token while deleting")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateIPSet refuses an IPv6 /0 range and creates no set, while the /8 range under the
    same name is accepted and read back in its fully expanded form.

    Reference: https://docs.aws.amazon.com/waf/latest/APIReference/API_CreateIPSet.html
    """
    wafv2 = ctx.client("wafv2")
    name = ctx.unique_name("sim2real-v6zero-")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    # Registered before the refused call, so a target that accepts it still has the set removed.
    ctx.on_cleanup(lambda: _remove_named(wafv2, name))

    got = _refused(lambda: wafv2.create_ip_set(
        Name=name, Scope=_SCOPE, IPAddressVersion="IPV6", Addresses=[_WHOLE_SPACE], Tags=tag,
    ))
    expected = (
        "WAFInvalidParameterException",
        "Error reason: The parameter contains formatting that is not valid., "
        f"field: IP_ADDRESS, parameter: {_WHOLE_SPACE}",
    )
    assert got == expected, f"creating an IP set holding {_WHOLE_SPACE} answered {got!r}, expected {expected!r}"

    leftover = _ids_named(wafv2, name)
    assert leftover == [], f"the refused create left {len(leftover)} IP set(s) named {name!r}"

    created = wafv2.create_ip_set(
        Name=name, Scope=_SCOPE, IPAddressVersion="IPV6", Addresses=[_NARROWER], Tags=tag,
    )["Summary"]
    assert created["Name"] == name, f"the accepted create returned name {created['Name']!r}"

    held = wafv2.get_ip_set(Name=name, Scope=_SCOPE, Id=created["Id"])["IPSet"]
    expanded = ipaddress.ip_network(_NARROWER).exploded
    assert held["Addresses"] == [expanded], (
        f"the /8 set reads back {held['Addresses']!r}, expected the expanded {[expanded]!r}"
    )
    assert held["IPAddressVersion"] == "IPV6", f"the set reads back as {held['IPAddressVersion']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
