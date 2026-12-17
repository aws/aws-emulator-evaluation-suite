"""describe-managed-rule-group-expired-version-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-managed-rule-group-expired-version-rejected"
GROUP = "managed-rule-groups"
SERVICES = ["wafv2"]

_SCOPE = "REGIONAL"
_VENDOR = "AWS"
_GROUP_NAME = "AWSManagedRulesCommonRuleSet"
# A static version of this AWS Managed Rules group that AWS has expired; the check depends on AWS
# keeping it expired rather than withdrawing it from DescribeManagedRuleGroup altogether.
_EXPIRED = "Version_1.2"
_NEVER_PUBLISHED = "Version_0.0"
_MISSING = "AWS WAF couldn’t perform the operation because your resource doesn’t exist."


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {got!r}")


def _offered_versions(wafv2):
    """(offered version names, the vendor's current default version) for the group."""
    names, default, marker = [], None, None
    while True:
        kwargs = {"VendorName": _VENDOR, "Name": _GROUP_NAME, "Scope": _SCOPE, "Limit": 100}
        if marker:
            kwargs["NextMarker"] = marker
        page = wafv2.list_available_managed_rule_group_versions(**kwargs)
        names.extend(v["Name"] for v in page.get("Versions", []))
        default = default or page.get("CurrentDefaultVersion")
        marker = page.get("NextMarker")
        if not marker or not page.get("Versions"):
            return names, default


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeManagedRuleGroup refuses an expired version with WAFExpiredManagedRuleGroupVersionException,
    tells it apart from a version never published, and describes a version still on offer.

    Reference: https://docs.aws.amazon.com/waf/latest/APIReference/API_DescribeManagedRuleGroup.html
    """
    wafv2 = ctx.client("wafv2")

    offered, current = _offered_versions(wafv2)
    assert offered, f"{_GROUP_NAME} offered no versions"
    assert _EXPIRED not in offered, f"expired {_EXPIRED} is still offered among {offered!r}"
    assert _NEVER_PUBLISHED not in offered, f"{_NEVER_PUBLISHED} is offered among {offered!r}"
    # The vendor's default version is the one new web ACLs get, so it is not one being expired.
    assert current in offered, f"default version {current!r} is not among the offered {offered!r}"

    described = wafv2.describe_managed_rule_group(
        VendorName=_VENDOR, Name=_GROUP_NAME, Scope=_SCOPE, VersionName=current
    )
    assert described.get("VersionName") == current, (
        f"describing {current!r} answered version {described.get('VersionName')!r}"
    )
    assert described.get("Capacity", 0) > 0 and described.get("Rules"), (
        f"an offered version describes its rules and capacity, got capacity "
        f"{described.get('Capacity')!r} and {len(described.get('Rules') or [])} rules"
    )

    expired = _refusal(lambda: wafv2.describe_managed_rule_group(
        VendorName=_VENDOR, Name=_GROUP_NAME, Scope=_SCOPE, VersionName=_EXPIRED
    ))
    assert expired == (
        "WAFExpiredManagedRuleGroupVersionException",
        f"You're trying to use an expired version ({_EXPIRED}) of {_GROUP_NAME} by {_VENDOR}.",
    ), f"describing the expired version answered {expired!r}"

    unknown = _refusal(lambda: wafv2.describe_managed_rule_group(
        VendorName=_VENDOR, Name=_GROUP_NAME, Scope=_SCOPE, VersionName=_NEVER_PUBLISHED
    ))
    assert unknown == ("WAFNonexistentItemException", _MISSING), (
        f"describing a version never published answered {unknown!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
