"""versioned-aws-managed-rule-groups-share-one-notification-topic."""
from __future__ import annotations

import re

from behavioral_harness import tags

CHECK = "versioned-aws-managed-rule-groups-share-one-notification-topic"
GROUP = "managed-rule-groups"
SERVICES = ["wafv2"]

_SCOPE = "REGIONAL"
# The managed-rule notification topic lives in us-east-1 whatever Region the caller uses.
_TOPIC_REGION = "us-east-1"


def _aws_groups(wafv2) -> list[dict]:
    """Every AWS-vendor summary ListAvailableManagedRuleGroups returns, across all pages."""
    groups, marker = [], None
    while True:
        page = wafv2.list_available_managed_rule_groups(
            Scope=_SCOPE, Limit=100, **({"NextMarker": marker} if marker else {}))
        groups += [g for g in page.get("ManagedRuleGroups", []) if g["VendorName"] == "AWS"]
        marker = page.get("NextMarker")
        if not marker or not page.get("ManagedRuleGroups"):
            return groups


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Every versioned AWS managed rule group names one and the same us-east-1 SNS topic, an
    explicit version names it too, and a group without versioning names no topic.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/waf-using-managed-rule-groups-sns-topic.html
    """
    wafv2 = ctx.client("wafv2")
    groups = _aws_groups(wafv2)
    versioned = sorted(g["Name"] for g in groups if g.get("VersioningSupported"))
    unversioned = sorted(g["Name"] for g in groups if not g.get("VersioningSupported"))
    assert versioned, f"no AWS managed rule group supports versioning; listed {len(groups)} group(s)"
    assert unversioned, (
        f"ListAvailableManagedRuleGroups lists no AWS group without versioning; listed {versioned!r}"
    )

    topics: dict[str, str | None] = {}
    for name in versioned + unversioned:
        described = wafv2.describe_managed_rule_group(VendorName="AWS", Name=name, Scope=_SCOPE)
        topics[name] = described.get("SnsTopicArn")

    missing = [n for n in versioned if not topics[n]]
    assert missing == [], f"versioned group(s) with no SnsTopicArn: {missing!r}"
    distinct = {topics[n] for n in versioned}
    assert len(distinct) == 1, (
        f"versioned AWS groups name {len(distinct)} different topics: {sorted(distinct)!r}"
    )
    topic = distinct.pop()
    parts = topic.split(":")
    assert len(parts) == 6 and parts[0] == "arn" and parts[2] == "sns", (
        f"the notification topic is not an SNS ARN: {topic!r}"
    )
    assert parts[3] == _TOPIC_REGION, f"the topic is in {parts[3]!r}, expected {_TOPIC_REGION!r}"
    assert re.fullmatch(r"\d{12}", parts[4]) and parts[4] != ctx.account, (
        "the topic's owner is not a separate 12-digit AWS account"
    )

    with_topic = [n for n in unversioned if topics[n]]
    assert with_topic == [], f"group(s) without versioning still name a topic: {with_topic!r}"

    pick = versioned[0]
    default = wafv2.list_available_managed_rule_group_versions(
        VendorName="AWS", Name=pick, Scope=_SCOPE)["CurrentDefaultVersion"]
    pinned = wafv2.describe_managed_rule_group(
        VendorName="AWS", Name=pick, Scope=_SCOPE, VersionName=default)
    assert pinned["VersionName"] == default, (
        f"{pick} at {default!r} described version {pinned.get('VersionName')!r}"
    )
    assert pinned.get("SnsTopicArn") == topic, (
        f"{pick} at {default!r} names topic {pinned.get('SnsTopicArn')!r}, not the shared one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
