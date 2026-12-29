"""anti-ddos-available-labels-name-each-rule-and-the-documented-signals."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "anti-ddos-available-labels-name-each-rule-and-the-documented-signals"
GROUP = "managed-rule-groups"
SERVICES = ["wafv2"]

_SCOPE = "REGIONAL"
_GROUP_NAME = "AWSManagedRulesAntiDDoSRuleSet"
_NAMESPACE = "awswaf:managed:aws:anti-ddos:"
# Group-level signals the anti-DDoS guide lists beside the per-rule labels.
_SIGNALS = {
    "event-detected", "ddos-request", "low-suspicion-ddos-request",
    "medium-suspicion-ddos-request", "high-suspicion-ddos-request", "challengeable-request",
}
# Token status labels the guide documents under both token prefixes.
_TOKEN_STATES = {
    "accepted", "absent", "rejected", "rejected:not_solved", "rejected:expired",
    "rejected:domain_mismatch", "rejected:invalid",
}
_TOKEN_PREFIXES = ("awswaf:managed:token:", "awswaf:managed:captcha:")


def _versions(waf) -> tuple[list[str], str | None]:
    """Every listed static version of the group and its CurrentDefaultVersion, across pages."""
    names, default, marker = [], None, None
    for _ in range(40):
        kw = {"VendorName": "AWS", "Name": _GROUP_NAME, "Scope": _SCOPE, "Limit": 5}
        if marker:
            kw["NextMarker"] = marker
        page = waf.list_available_managed_rule_group_versions(**kw)
        names += [v["Name"] for v in page["Versions"]]
        default = page.get("CurrentDefaultVersion", default)
        marker = page.get("NextMarker")
        if not marker:
            return names, default
    raise AssertionError(f"the version listing of {_GROUP_NAME} still had a NextMarker after 40 pages")


def _reference_capacity(waf) -> int:
    """CheckCapacity of a web ACL rule that references the group with challenges disabled."""
    statement = {
        "VendorName": "AWS",
        "Name": _GROUP_NAME,
        "ManagedRuleGroupConfigs": [{
            "AWSManagedRulesAntiDDoSRuleSet": {
                "ClientSideActionConfig": {"Challenge": {"UsageOfAction": "DISABLED"}},
            },
        }],
    }
    rule = {
        "Name": "anti-ddos",
        "Priority": 0,
        "Statement": {"ManagedRuleGroupStatement": statement},
        "OverrideAction": {"None": {}},
        "VisibilityConfig": {
            "SampledRequestsEnabled": False,
            "CloudWatchMetricsEnabled": False,
            "MetricName": "antiddos",
        },
    }
    return waf.check_capacity(Scope=_SCOPE, Rules=[rule])["Capacity"]


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The anti-DDoS group's AvailableLabels hold its rules' labels, the documented signals and
    token labels, nothing outside those namespaces, and the same set at its default version.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/aws-managed-rule-groups-anti-ddos.html
    """
    waf = ctx.client("wafv2")

    group = waf.describe_managed_rule_group(VendorName="AWS", Name=_GROUP_NAME, Scope=_SCOPE)
    rules = [r["Name"] for r in group["Rules"]]
    assert rules, f"DescribeManagedRuleGroup listed no rules for {_GROUP_NAME}: {group!r}"
    labels = [lbl["Name"] for lbl in group["AvailableLabels"]]
    assert len(set(labels)) == len(labels), f"a label is listed twice: {sorted(labels)!r}"

    per_rule = {_NAMESPACE + r for r in rules}
    assert per_rule <= set(labels), (
        f"AvailableLabels lack the labels of rules {sorted(per_rule - set(labels))!r}"
    )
    documented = {_NAMESPACE + s for s in _SIGNALS}
    documented |= {p + s for p in _TOKEN_PREFIXES for s in _TOKEN_STATES}
    assert documented <= set(labels), (
        f"AvailableLabels lack the documented signals {sorted(documented - set(labels))!r}"
    )
    stray = [lbl for lbl in labels if not lbl.startswith((_NAMESPACE, *_TOKEN_PREFIXES))]
    assert not stray, f"AvailableLabels outside the group and token namespaces: {sorted(stray)!r}"

    consumed = {lbl["Name"] for lbl in group.get("ConsumedLabels", [])}
    assert _NAMESPACE + "challengeable-request" in consumed, (
        f"the challenge rules match on challengeable-request, ConsumedLabels are {sorted(consumed)!r}"
    )
    assert consumed <= set(labels), (
        f"ConsumedLabels name labels the group does not publish: {sorted(consumed - set(labels))!r}"
    )

    versions, default = _versions(waf)
    assert default in versions, f"CurrentDefaultVersion {default!r} is not among {versions!r}"
    pinned = waf.describe_managed_rule_group(
        VendorName="AWS", Name=_GROUP_NAME, Scope=_SCOPE, VersionName=default
    )
    assert pinned.get("VersionName") == default, (
        f"asked for {default!r}, DescribeManagedRuleGroup answered {pinned.get('VersionName')!r}"
    )
    pinned_labels = {lbl["Name"] for lbl in pinned["AvailableLabels"]}
    assert pinned_labels == set(labels), (
        f"the default version {default!r} publishes other labels: missing "
        f"{sorted(set(labels) - pinned_labels)!r}, extra {sorted(pinned_labels - set(labels))!r}"
    )

    capacity = _reference_capacity(waf)
    assert capacity == group["Capacity"], (
        f"CheckCapacity of a reference is {capacity!r}, the group reports {group['Capacity']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
