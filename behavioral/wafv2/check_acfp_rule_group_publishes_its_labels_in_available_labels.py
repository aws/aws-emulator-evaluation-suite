"""acfp-rule-group-publishes-its-labels-in-available-labels."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "acfp-rule-group-publishes-its-labels-in-available-labels"
GROUP = "managed-rule-groups"
SERVICES = ["wafv2"]

_VENDOR = "AWS"
_GROUP = "AWSManagedRulesACFPRuleSet"
_NAMESPACE = "awswaf:managed:aws:acfp:"

# Labels the ACFP rules listing documents for its rules.
_DOCUMENTED = {
    "awswaf:managed:aws:acfp:unsupported:cognito_idp",
    "awswaf:managed:aws:acfp:risk_score:high",
    "awswaf:managed:aws:acfp:signal:credential_compromised",
    "awswaf:managed:aws:acfp:signal:automated_browser",
    "awswaf:managed:aws:acfp:signal:browser_inconsistency",
    "awswaf:managed:aws:acfp:aggregate:volumetric:ip:creation:high",
    "awswaf:managed:aws:acfp:aggregate:volumetric:session:creation:high",
    "awswaf:managed:aws:acfp:aggregate:volumetric:phone_number:high",
}

_ACFP_CONFIG = {
    "AWSManagedRulesACFPRuleSet": {
        "CreationPath": "/signup",
        "RegistrationPagePath": "/register",
        "RequestInspection": {
            "PayloadType": "JSON",
            "UsernameField": {"Identifier": "/username"},
            "PasswordField": {"Identifier": "/password"},
            "EmailField": {"Identifier": "/email"},
        },
    }
}


def _visibility(metric: str) -> dict:
    return {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
            "MetricName": metric}


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeManagedRuleGroup lists the ACFP group's labels in AvailableLabels, all under its
    namespace, its consumed labels among them, and a web ACL rule matching one of them is priced
    on top of the capacity the group reports.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/aws-managed-rule-groups-acfp.html
    """
    waf = ctx.client("wafv2")
    described = waf.describe_managed_rule_group(VendorName=_VENDOR, Name=_GROUP, Scope="REGIONAL")

    available = [lbl["Name"] for lbl in described["AvailableLabels"]]
    assert len(available) == len(set(available)), (
        f"AvailableLabels repeats a label: {sorted(available)!r}"
    )
    outside = sorted(n for n in available if not n.startswith(_NAMESPACE))
    assert outside == [], f"labels outside {_NAMESPACE!r}: {outside!r}"
    missing = sorted(_DOCUMENTED - set(available))
    assert missing == [], f"documented ACFP labels absent from AvailableLabels: {missing!r}"

    consumed = {lbl["Name"] for lbl in described["ConsumedLabels"]}
    assert consumed, "the ACFP group reports no ConsumedLabels"
    unpublished = sorted(consumed - set(available))
    assert unpublished == [], f"consumed labels the group never publishes: {unpublished!r}"

    rules = {r["Name"] for r in described["Rules"]}
    assert {"RiskScoreHigh", "AllRequests", "UnsupportedCognitoIDP"} <= rules, (
        f"documented ACFP rules missing from Rules: {sorted(rules)!r}"
    )
    group_wcu = described["Capacity"]
    assert group_wcu == 50, f"the ACFP group reports {group_wcu!r} WCU, documented as 50"

    group_rule = {
        "Name": "acfp", "Priority": 0, "OverrideAction": {"Count": {}},
        "Statement": {"ManagedRuleGroupStatement": {
            "VendorName": _VENDOR, "Name": _GROUP, "ManagedRuleGroupConfigs": [_ACFP_CONFIG],
        }},
        "VisibilityConfig": _visibility("acfp"),
    }
    label_rule = {
        "Name": "risk-high", "Priority": 1, "Action": {"Block": {}},
        "Statement": {"LabelMatchStatement": {
            "Scope": "LABEL", "Key": "awswaf:managed:aws:acfp:risk_score:high",
        }},
        "VisibilityConfig": _visibility("riskhigh"),
    }
    alone = waf.check_capacity(Scope="REGIONAL", Rules=[group_rule])["Capacity"]
    assert alone == group_wcu, (
        f"CheckCapacity priced the ACFP group at {alone!r} WCU, the group reports {group_wcu!r}"
    )
    label_alone = waf.check_capacity(Scope="REGIONAL", Rules=[label_rule])["Capacity"]
    both = waf.check_capacity(Scope="REGIONAL", Rules=[group_rule, label_rule])["Capacity"]
    assert both == group_wcu + label_alone, (
        f"the group and a rule on its label cost {both!r} WCU, expected "
        f"{group_wcu!r} + {label_alone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
