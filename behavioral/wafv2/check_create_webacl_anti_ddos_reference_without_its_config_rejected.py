"""create-webacl-anti-ddos-reference-without-its-config-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-webacl-anti-ddos-reference-without-its-config-rejected"
GROUP = "managed-rule-groups"
SERVICES = ["wafv2"]

_SCOPE = "REGIONAL"
_GROUP_NAME = "AWSManagedRulesAntiDDoSRuleSet"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _visibility(metric: str) -> dict:
    return {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False, "MetricName": metric}


def _rule(configs: list[dict] | None) -> dict:
    """A rule referencing the anti-DDoS group, with ManagedRuleGroupConfigs only when given."""
    statement = {"VendorName": "AWS", "Name": _GROUP_NAME}
    if configs is not None:
        statement["ManagedRuleGroupConfigs"] = configs
    return {
        "Name": "anti-ddos",
        "Priority": 0,
        "Statement": {"ManagedRuleGroupStatement": statement},
        "OverrideAction": {"None": {}},
        "VisibilityConfig": _visibility("antiddos"),
    }


def _named(waf, name: str) -> list[str]:
    """Ids of the regional web ACLs called ``name``, across every page."""
    ids, marker = [], None
    for _ in range(100):
        kw = {"Scope": _SCOPE, "Limit": 100}
        if marker:
            kw["NextMarker"] = marker
        page = waf.list_web_acls(**kw)
        ids += [a["Id"] for a in page["WebACLs"] if a["Name"] == name]
        marker = page.get("NextMarker")
        if not marker:
            return ids
    raise AssertionError("ListWebACLs still had a NextMarker after 100 pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A web ACL rule that references the anti-DDoS group must carry its ManagedRuleGroupConfigs:
    CreateWebACL without them fails WAFInvalidParameterException and no web ACL is created.

    Reference: https://docs.aws.amazon.com/waf/latest/APIReference/API_AWSManagedRulesAntiDDoSRuleSet.html
    """
    waf = ctx.client("wafv2")
    name = ctx.unique_name("sim2real-ddoscfg-")

    # The legal neighbour: the same reference with the group's required config is valid.
    configured = _rule([{"AWSManagedRulesAntiDDoSRuleSet": {
        "ClientSideActionConfig": {"Challenge": {"UsageOfAction": "DISABLED"}},
    }}])
    capacity = waf.check_capacity(Scope=_SCOPE, Rules=[configured])["Capacity"]
    group = waf.describe_managed_rule_group(VendorName="AWS", Name=_GROUP_NAME, Scope=_SCOPE)
    assert capacity == group["Capacity"], (
        f"CheckCapacity of the configured reference is {capacity!r}, "
        f"the group reports {group['Capacity']!r}"
    )

    try:
        created = waf.create_web_acl(
            Name=name, Scope=_SCOPE, DefaultAction={"Allow": {}}, Rules=[_rule(None)],
            VisibilityConfig=_visibility("ddoscfg"), Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["Summary"]
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(_teardown(
            lambda acl_id=created["Id"]: waf.delete_web_acl(
                Name=name, Scope=_SCOPE, Id=acl_id,
                LockToken=waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)["LockToken"],
            ),
            "WAFNonexistentItemException",
        ))
        raise AssertionError("CreateWebACL accepted an anti-DDoS reference without its config")
    assert got == (
        "WAFInvalidParameterException",
        "Error reason: REQUIRED_FIELD_MISSING, field: MANAGED_RULE_GROUP_CONFIG, "
        "parameter: ManagedRuleGroupStatement",
    ), f"CreateWebACL with an unconfigured anti-DDoS reference answered {got!r}"

    leftover = _named(waf, name)
    assert leftover == [], f"the refused CreateWebACL still created {len(leftover)} web ACL(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
