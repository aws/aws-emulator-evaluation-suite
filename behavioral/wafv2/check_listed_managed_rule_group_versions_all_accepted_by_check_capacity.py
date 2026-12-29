"""listed-managed-rule-group-versions-all-accepted-by-check-capacity."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "listed-managed-rule-group-versions-all-accepted-by-check-capacity"
GROUP = "managed-rule-groups"
SERVICES = ["wafv2"]

SCOPE = "REGIONAL"
VENDOR = "AWS"
RULE_SET = "AWSManagedRulesCommonRuleSet"
# A static version of this rule set that has passed its expiry and so is no longer listed.
RETIRED = "Version_1.2"
_VERSION_NAME = re.compile(r"^[\w#:\.\-/]+$")


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an answer instead fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


def _listed(waf, ctx) -> tuple[list[str], str | None]:
    """Every version name the listing offers, in order, and the default it names."""
    names: list[str] = []
    default = None
    marker = None
    while True:
        request = {"VendorName": VENDOR, "Name": RULE_SET, "Scope": SCOPE, "Limit": 100}
        if marker:
            request["NextMarker"] = marker
        page = waf.list_available_managed_rule_group_versions(**request)
        names.extend(v["Name"] for v in page["Versions"])
        default = default or page.get("CurrentDefaultVersion")
        marker = page.get("NextMarker")
        if not marker:
            return names, default
        assert (ctx.time_left() or 900.0) >= 60, "the time budget ran out before the listing ended"


def _rule(version: str | None) -> dict:
    statement = {"VendorName": VENDOR, "Name": RULE_SET}
    if version is not None:
        statement["Version"] = version
    return {
        "Name": "common-set", "Priority": 0, "OverrideAction": {"None": {}},
        "Statement": {"ManagedRuleGroupStatement": statement},
        "VisibilityConfig": {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
                             "MetricName": "common-set"},
    }


@tags("axis:happy-path", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Every version ListAvailableManagedRuleGroupVersions offers can still be chosen: CheckCapacity
    prices each at its described capacity, while an expired version is unlisted and refused.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/waf-managed-rule-groups-versioning.html
    """
    waf = ctx.client("wafv2")
    names, default = _listed(waf, ctx)
    assert names, f"{RULE_SET} lists no versions"
    assert len(names) == len(set(names)), f"the version listing repeats a name: {names!r}"
    assert all(_VERSION_NAME.match(n) for n in names), f"a listed name is malformed: {names!r}"
    assert default and _VERSION_NAME.match(default), f"the listing names default {default!r}"
    assert RETIRED not in names, f"the expired {RETIRED} is still listed among {names!r}"

    for version in names:
        described = waf.describe_managed_rule_group(
            VendorName=VENDOR, Name=RULE_SET, Scope=SCOPE, VersionName=version)
        assert described["VersionName"] == version, (
            f"describing {version!r} answered version {described['VersionName']!r}"
        )
        assert described["Capacity"] > 0, f"{version!r} describes capacity {described['Capacity']!r}"
        priced = waf.check_capacity(Scope=SCOPE, Rules=[_rule(version)])["Capacity"]
        assert priced == described["Capacity"], (
            f"CheckCapacity priced listed {version!r} at {priced!r}, "
            f"DescribeManagedRuleGroup reports {described['Capacity']!r}"
        )

    unpinned = waf.check_capacity(Scope=SCOPE, Rules=[_rule(None)])["Capacity"]
    default_capacity = waf.describe_managed_rule_group(
        VendorName=VENDOR, Name=RULE_SET, Scope=SCOPE)["Capacity"]
    assert unpinned == default_capacity, (
        f"an unpinned reference is priced at {unpinned!r}, an unversioned describe at "
        f"{default_capacity!r}"
    )

    retired = _refused(lambda: waf.check_capacity(Scope=SCOPE, Rules=[_rule(RETIRED)]))
    assert retired == (
        "WAFExpiredManagedRuleGroupVersionException",
        f"You're trying to use an expired version ({RETIRED}) of {RULE_SET} by {VENDOR}.",
    ), f"CheckCapacity of the expired version answered {retired!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
