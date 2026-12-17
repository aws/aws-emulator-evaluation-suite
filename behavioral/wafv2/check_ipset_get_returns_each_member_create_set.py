"""ipset-get-returns-each-member-create-set."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ipset-get-returns-each-member-create-set"
GROUP = "ip-set"
SERVICES = ["wafv2"]

_SCOPE = "REGIONAL"
_ADDRESSES = ["192.0.2.44/32", "198.51.100.0/24", "10.20.0.0/16", "203.0.113.128/25"]
_DESCRIPTION = "Blocked sources: docs ranges, one host @ /32, private /16."


def _gone(fn):
    """Run a delete; only WAFNonexistentItemException means it is already gone."""

    def run_undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "WAFNonexistentItemException":
                raise

    return run_undo


def _delete_ip_set(waf, name: str, set_id: str) -> None:
    token = waf.get_ip_set(Name=name, Scope=_SCOPE, Id=set_id)["LockToken"]
    waf.delete_ip_set(Name=name, Scope=_SCOPE, Id=set_id, LockToken=token)


def _listed(waf, set_id: str):
    """The ListIPSets summary for set_id, following NextMarker to the end."""
    kwargs = {"Scope": _SCOPE, "Limit": 100}
    while True:
        page = waf.list_ip_sets(**kwargs)
        for summary in page.get("IPSets", []):
            if summary["Id"] == set_id:
                return summary
        marker = page.get("NextMarker")
        if not marker or not page.get("IPSets"):
            return None
        kwargs["NextMarker"] = marker


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetIPSet returns the Name, Description, IPAddressVersion and every CIDR CreateIPSet was
    given, and ListIPSets and ListTagsForResource agree with it for the same set.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/waf-ip-set-managing.html
    """
    waf = ctx.client("wafv2")
    name = ctx.unique_name("sim2real-ipset-")

    summary = waf.create_ip_set(
        Name=name,
        Scope=_SCOPE,
        Description=_DESCRIPTION,
        IPAddressVersion="IPV4",
        Addresses=list(_ADDRESSES),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    ctx.on_cleanup(_gone(lambda: _delete_ip_set(waf, name, summary["Id"])))

    got = waf.get_ip_set(Name=name, Scope=_SCOPE, Id=summary["Id"])
    ip_set = got["IPSet"]
    assert ip_set["Name"] == name, f"Name read back as {ip_set['Name']!r}"
    assert ip_set["Id"] == summary["Id"], "GetIPSet returned a different Id than CreateIPSet"
    assert ip_set["ARN"] == summary["ARN"], "GetIPSet returned a different ARN than CreateIPSet"
    assert ip_set.get("Description") == _DESCRIPTION, (
        f"Description read back as {ip_set.get('Description')!r}"
    )
    assert ip_set["IPAddressVersion"] == "IPV4", (
        f"IPAddressVersion read back as {ip_set['IPAddressVersion']!r}"
    )
    assert sorted(ip_set["Addresses"]) == sorted(_ADDRESSES), (
        f"Addresses read back as {sorted(ip_set['Addresses'])!r}, expected {sorted(_ADDRESSES)!r}"
    )
    assert got["LockToken"] == summary["LockToken"], (
        "an untouched set's LockToken changed between CreateIPSet and GetIPSet"
    )

    listed = _listed(waf, summary["Id"])
    assert listed is not None, "the new IP set is missing from ListIPSets"
    assert (listed["Name"], listed.get("Description")) == (name, _DESCRIPTION), (
        f"ListIPSets summary has Name/Description {(listed['Name'], listed.get('Description'))!r}"
    )

    tag_info = waf.list_tags_for_resource(ResourceARN=summary["ARN"])["TagInfoForResource"]
    tags_read = {t["Key"]: t["Value"] for t in tag_info.get("TagList", [])}
    assert tags_read.get("sim2real") == CHECK, f"tags read back as {tags_read!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
