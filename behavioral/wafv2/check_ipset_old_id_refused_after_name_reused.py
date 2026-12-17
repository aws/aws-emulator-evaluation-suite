"""ipset-old-id-refused-after-name-reused."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ipset-old-id-refused-after-name-reused"
GROUP = "ipset-delete"
SERVICES = ["wafv2"]

SCOPE = "REGIONAL"
GONE = "WAFNonexistentItemException"
GONE_TEXT = "AWS WAF couldn’t perform the operation because your resource doesn’t exist."
ID_FORM = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")
FIRST_RANGE = ["192.0.2.0/24"]
SECOND_RANGE = ["198.51.100.0/24"]


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _drop_ip_set(waf, name, set_id):
    """Delete one IP set by name and id; an IP set already gone counts as deleted."""
    try:
        token = waf.get_ip_set(Name=name, Scope=SCOPE, Id=set_id)["LockToken"]
        waf.delete_ip_set(Name=name, Scope=SCOPE, Id=set_id, LockToken=token)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != GONE:
            raise


def _make_ip_set(ctx, waf, name, addresses):
    """Create one tagged IPv4 set, register its delete and check its Id and ARN forms."""
    summary = waf.create_ip_set(
        Name=name, Scope=SCOPE, IPAddressVersion="IPV4", Addresses=addresses,
        Description="sim2real ip set", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    ctx.on_cleanup(lambda sid=summary["Id"]: _drop_ip_set(waf, name, sid))
    assert ID_FORM.fullmatch(summary["Id"]), f"CreateIPSet returned Id {summary['Id']!r}"
    assert re.fullmatch(
        rf"arn:[^:]+:wafv2:{re.escape(ctx.region)}:{ctx.account}:regional/ipset/"
        rf"{re.escape(name)}/{summary['Id']}", summary["ARN"]), (
        f"CreateIPSet ARN {summary['ARN']!r} does not name the region, account, name and Id"
    )
    return summary


def _listed_ids(waf, name):
    ids, marker = [], None
    while True:
        kw = {"Scope": SCOPE, "Limit": 100}
        if marker:
            kw["NextMarker"] = marker
        page = waf.list_ip_sets(**kw)
        ids += [s["Id"] for s in page.get("IPSets", []) if s["Name"] == name]
        marker = page.get("NextMarker")
        if not marker or not page.get("IPSets"):
            return ids


def _until_listed(waf, name, want):
    deadline = time.monotonic() + 60
    while True:
        ids = _listed_ids(waf, name)
        if ids == want:
            return ids
        if time.monotonic() > deadline:
            raise AssertionError(f"ListIPSets shows ids {ids!r} for the name, expected {want!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A deleted IP set's Id stays refused by GetIPSet and UpdateIPSet with WAFNonexistentItemException
    even after its name is reused, while the new IP set under that name gets its own Id and list.
    """
    waf = ctx.client("wafv2")
    name = ctx.unique_name("sim2real-ipreuse-")

    first = _make_ip_set(ctx, waf, name, FIRST_RANGE)
    read = waf.get_ip_set(Name=name, Scope=SCOPE, Id=first["Id"])
    assert read["IPSet"]["Addresses"] == FIRST_RANGE, f"first IP set holds {read['IPSet']!r}"
    stale_token = read["LockToken"]
    waf.delete_ip_set(Name=name, Scope=SCOPE, Id=first["Id"], LockToken=stale_token)

    got = _refusal(lambda: waf.get_ip_set(Name=name, Scope=SCOPE, Id=first["Id"]))
    assert got == (GONE, GONE_TEXT), f"GetIPSet on the deleted Id answered {got!r}"
    got = _refusal(lambda: waf.update_ip_set(
        Name=name, Scope=SCOPE, Id=first["Id"], Addresses=SECOND_RANGE, LockToken=stale_token))
    assert got == (GONE, GONE_TEXT), f"UpdateIPSet on the deleted Id answered {got!r}"

    second = _make_ip_set(ctx, waf, name, SECOND_RANGE)
    assert second["Id"] != first["Id"], "the IP set created under a reused name kept the old Id"
    assert second["Name"] == name, f"the new IP set is named {second['Name']!r}"
    fresh = waf.get_ip_set(Name=name, Scope=SCOPE, Id=second["Id"])["IPSet"]
    assert fresh["Addresses"] == SECOND_RANGE, f"the new IP set holds {fresh['Addresses']!r}"

    got = _refusal(lambda: waf.get_ip_set(Name=name, Scope=SCOPE, Id=first["Id"]))
    assert got == (GONE, GONE_TEXT), (
        f"GetIPSet on the old Id answered {got!r} once the name was reused"
    )
    got = _refusal(lambda: waf.update_ip_set(
        Name=name, Scope=SCOPE, Id=first["Id"], Addresses=FIRST_RANGE, LockToken=stale_token))
    assert got == (GONE, GONE_TEXT), (
        f"UpdateIPSet on the old Id answered {got!r} once the name was reused"
    )
    kept = waf.get_ip_set(Name=name, Scope=SCOPE, Id=second["Id"])["IPSet"]
    assert kept["Addresses"] == SECOND_RANGE, (
        f"the refused update on the old Id changed the new IP set to {kept['Addresses']!r}"
    )
    _until_listed(waf, name, [second["Id"]])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
