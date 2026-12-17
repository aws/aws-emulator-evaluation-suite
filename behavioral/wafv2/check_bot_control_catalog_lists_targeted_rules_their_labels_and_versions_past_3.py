"""bot-control-catalog-lists-targeted-rules-their-labels-and-versions-past-3."""
from __future__ import annotations

import re

from behavioral_harness import tags

CHECK = "bot-control-catalog-lists-targeted-rules-their-labels-and-versions-past-3"
GROUP = "managed-rule-groups"
SERVICES = ["wafv2"]

SCOPE = "REGIONAL"
BOT = "AWSManagedRulesBotControlRuleSet"
DDOS = "AWSManagedRulesAntiDDoSRuleSet"
LABEL_PREFIX = "awswaf:managed:aws:bot-control:"
# Rules the Bot Control guide documents for the common and the targeted inspection levels.
COMMON_RULES = {"CategoryHttpLibrary", "CategorySearchEngine", "SignalNonBrowserUserAgent",
                "SignalAutomatedBrowser"}
TARGETED_RULES = {"TGT_TokenAbsent", "TGT_VolumetricIpTokenAbsent", "TGT_VolumetricSession",
                  "TGT_SignalAutomatedBrowser"}
# The anti-DDoS guide documents exactly these three rules.
DDOS_RULES = {"ChallengeAllDuringEvent", "ChallengeDDoSRequests", "DDoSRequests"}
_VERSION = re.compile(r"Version_(\d+)\.(\d+)")


def _versions(waf, name: str):
    """(every listed version name, CurrentDefaultVersion), following NextMarker."""
    names, default, marker = [], None, None
    for _ in range(20):
        kw = {"VendorName": "AWS", "Name": name, "Scope": SCOPE, "Limit": 10}
        if marker:
            kw["NextMarker"] = marker
        page = waf.list_available_managed_rule_group_versions(**kw)
        names += [v["Name"] for v in page.get("Versions", [])]
        default = page.get("CurrentDefaultVersion", default)
        marker = page.get("NextMarker")
        if not marker:
            return names, default
    raise AssertionError(f"version listing of {name} did not end within 20 pages")


def _number(version: str) -> tuple:
    m = _VERSION.fullmatch(version)
    return (int(m.group(1)), int(m.group(2))) if m else (-1, -1)


def _capacity_of_reference(waf, version=None) -> int:
    ref = {"VendorName": "AWS", "Name": BOT}
    if version:
        ref["Version"] = version
    rule = {"Name": "bot", "Priority": 0, "OverrideAction": {"None": {}},
            "Statement": {"ManagedRuleGroupStatement": ref},
            "VisibilityConfig": {"SampledRequestsEnabled": False,
                                 "CloudWatchMetricsEnabled": False, "MetricName": "bot"}}
    return waf.check_capacity(Scope=SCOPE, Rules=[rule])["Capacity"]


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Bot Control lists common and TGT_ rules with a label for each at its default and newest
    versions, offers versions past Version_3.0, and the anti-DDoS group lists its three rules.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/aws-managed-rule-groups-bot.html
    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/aws-managed-rule-groups-anti-ddos.html
    """
    waf = ctx.client("wafv2")

    listed, default = _versions(waf, BOT)
    numbered = [v for v in listed if _VERSION.fullmatch(v)]
    assert "Version_3.0" in numbered, f"Bot Control versions listed: {listed!r}"
    newer = sorted((v for v in numbered if _number(v) > (3, 0)), key=_number)
    assert newer, f"no Bot Control version past Version_3.0 is listed: {listed!r}"
    assert default in listed, f"CurrentDefaultVersion {default!r} is not among {listed!r}"
    assert len(set(listed)) == len(listed), f"a version is listed twice: {listed!r}"

    for version in (None, newer[-1]):
        kw = {"VersionName": version} if version else {}
        group = waf.describe_managed_rule_group(VendorName="AWS", Name=BOT, Scope=SCOPE, **kw)
        where = version or "the default version"
        if version:
            assert group.get("VersionName") == version, (
                f"DescribeManagedRuleGroup for {version} reported {group.get('VersionName')!r}")
        rules = {r["Name"] for r in group["Rules"]}
        labels = {lbl["Name"] for lbl in group["AvailableLabels"]}
        assert COMMON_RULES <= rules, f"{where} lacks {sorted(COMMON_RULES - rules)}"
        assert TARGETED_RULES <= rules, f"{where} lacks {sorted(TARGETED_RULES - rules)}"
        unlabelled = sorted(r for r in COMMON_RULES | TARGETED_RULES
                            if LABEL_PREFIX + r not in labels)
        assert not unlabelled, f"{where} publishes no label for the rules {unlabelled}"
        assert group["Capacity"] == _capacity_of_reference(waf, version), (
            f"CheckCapacity of a reference to {where} differs from its Capacity "
            f"{group['Capacity']!r}")

    ddos = waf.describe_managed_rule_group(VendorName="AWS", Name=DDOS, Scope=SCOPE)
    ddos_rules = {r["Name"] for r in ddos["Rules"]}
    assert DDOS_RULES <= ddos_rules, (
        f"{DDOS} lacks {sorted(DDOS_RULES - ddos_rules)}; it listed {sorted(ddos_rules)}")
    assert all(r.get("Action") for r in ddos["Rules"]), f"an anti-DDoS rule has no Action: {ddos!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
