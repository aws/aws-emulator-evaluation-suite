"""ipset-address-without-prefix-length-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ipset-address-without-prefix-length-rejected"
GROUP = "ip-sets"
SERVICES = ["wafv2"]

_SCOPE = "REGIONAL"
_HOST = "192.0.2.44"


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {got!r}")


def _own_sets(wafv2, prefix):
    found, marker = {}, None
    while True:
        kwargs = {"Scope": _SCOPE, "Limit": 100}
        if marker:
            kwargs["NextMarker"] = marker
        page = wafv2.list_ip_sets(**kwargs)
        found.update({s["Name"]: s["Id"] for s in page.get("IPSets", []) if s["Name"].startswith(prefix)})
        marker = page.get("NextMarker")
        if not marker or not page.get("IPSets"):
            return found


def _listed_until(wafv2, prefix, want, budget_s=60.0):
    """Poll the own-prefix listing until it equals ``want``; raise with the last view."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = _own_sets(wafv2, prefix)
        if seen == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"own IP sets listed {seen!r}, expected {want!r}")
        time.sleep(2)


def _drop_set(wafv2, name, set_id):
    try:
        token = wafv2.get_ip_set(Name=name, Scope=_SCOPE, Id=set_id)["LockToken"]
        wafv2.delete_ip_set(Name=name, Scope=_SCOPE, Id=set_id, LockToken=token)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "WAFNonexistentItemException":
            raise


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateIPSet takes addresses only in CIDR notation: a single host written without its prefix
    length is refused and creates nothing, while the same host as a /32 is stored as given.

    Reference: https://docs.aws.amazon.com/waf/latest/APIReference/API_CreateIPSet.html
    """
    wafv2 = ctx.client("wafv2")
    name = ctx.unique_name("sim2real-bareip-")
    tags_ = [{"Key": "sim2real", "Value": CHECK}]

    def _create(addresses):
        return wafv2.create_ip_set(
            Name=name, Scope=_SCOPE, IPAddressVersion="IPV4", Addresses=addresses, Tags=tags_,
        )

    holder = {}

    def _attempt():
        holder["made"] = _create([_HOST])
        ctx.on_cleanup(lambda s=holder["made"]["Summary"]["Id"]: _drop_set(wafv2, name, s))
        return holder["made"]

    got = _refusal(_attempt)
    assert got == (
        "WAFInvalidParameterException",
        f"Error reason: The parameter contains formatting that is not valid., field: IP_ADDRESS, parameter: {_HOST}",
    ), f"CreateIPSet with a bare host address answered {got!r}"
    _listed_until(wafv2, name, {})

    made = _create([f"{_HOST}/32"])["Summary"]
    ctx.on_cleanup(lambda s=made["Id"]: _drop_set(wafv2, name, s))
    stored = wafv2.get_ip_set(Name=name, Scope=_SCOPE, Id=made["Id"])["IPSet"]
    assert stored["Addresses"] == [f"{_HOST}/32"], f"stored addresses were {stored['Addresses']!r}"
    _listed_until(wafv2, name, {name: made["Id"]})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
