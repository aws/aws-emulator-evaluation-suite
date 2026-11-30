"""nfwr-forward-to-sfe-policy-round-trips-without-rule-groups."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "nfwr-forward-to-sfe-policy-round-trips-without-rule-groups"
GROUP = "firewall-policy"
SERVICES = ["network-firewall"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A rule-group-free policy round-trips its two declared defaults, keeps every omitted
    reference/action key absent, and reports ACTIVE, unassociated, zero consumed capacity and the
    AWS-owned key by default."""
    nfw = ctx.client("network-firewall")
    name = ctx.unique_name("sim2real-nfwr-pol-")
    arn = _policy(ctx, nfw, name)

    got = nfw.describe_firewall_policy(FirewallPolicyArn=arn)
    doc = got["FirewallPolicy"]
    assert doc == _POLICY, f"the policy document round-tripped as {doc!r}, declared {_POLICY!r}"
    for omitted in ("StatelessRuleGroupReferences", "StatefulRuleGroupReferences",
                    "StatefulDefaultActions", "StatelessCustomActions", "StatefulEngineOptions"):
        assert omitted not in doc, f"{omitted} was never declared but reads {doc.get(omitted)!r}"

    meta = got["FirewallPolicyResponse"]
    assert (meta["FirewallPolicyName"], meta["FirewallPolicyArn"]) == (name, arn), (
        f"policy identity reads {(meta['FirewallPolicyName'], meta['FirewallPolicyArn'])!r}")
    facts = {k: meta.get(k) for k in ("FirewallPolicyStatus", "NumberOfAssociations",
                                      "ConsumedStatelessRuleCapacity", "ConsumedStatefulRuleCapacity")}
    assert facts == {"FirewallPolicyStatus": "ACTIVE", "NumberOfAssociations": 0,
                     "ConsumedStatelessRuleCapacity": 0, "ConsumedStatefulRuleCapacity": 0}, (
        f"policy metadata reads {facts!r}")
    assert meta.get("EncryptionConfiguration", {}).get("Type") == "AWS_OWNED_KMS_KEY", (
        f"default encryption reads {meta.get('EncryptionConfiguration')!r}")
    assert got["UpdateToken"], f"DescribeFirewallPolicy returned no UpdateToken: {got!r}"


def _teardown(undo, *not_found: str):
    """A cleanup running undo(); only the resource's own not_found codes mean it is gone."""
    from botocore.exceptions import ClientError

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


#: The policy: no rule groups, both stateless defaults forward to the stateful engine.
_POLICY = {
    "StatelessDefaultActions": ["aws:forward_to_sfe"],
    "StatelessFragmentDefaultActions": ["aws:forward_to_sfe"],
}


def _policy(ctx, nfw, name: str) -> str:
    """A firewall policy, tagged for cleanup discovery."""
    arn = nfw.create_firewall_policy(
        FirewallPolicyName=name, FirewallPolicy=dict(_POLICY),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["FirewallPolicyResponse"]["FirewallPolicyArn"]
    ctx.on_cleanup(_teardown(lambda: nfw.delete_firewall_policy(FirewallPolicyArn=arn),
                              "ResourceNotFoundException"))
    return arn


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
