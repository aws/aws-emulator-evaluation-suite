"""egress-top-level-rule-members-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "egress-top-level-rule-members-rejected"
GROUP = "security-group-egress"
SERVICES = ["ec2"]

_RANGE = "198.51.100.0/24"
_PORT = 8443


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _tag_spec(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name},
                                            {"Key": "Name", "Value": name}]}]


def _egress_rules(ec2, group_id: str) -> list[dict]:
    rules = []
    for page in ec2.get_paginator("describe_security_group_rules").paginate(
        Filters=[{"Name": "group-id", "Values": [group_id]}]
    ):
        rules.extend(r for r in page["SecurityGroupRules"] if r["IsEgress"])
    return rules


def _wait_rules(ec2, group_id: str, settled, what: str) -> list[dict]:
    """Poll the group's egress rules until ``settled(rules)`` holds; raise on timeout."""
    deadline = time.monotonic() + 60
    while True:
        rules = _egress_rules(ec2, group_id)
        if settled(rules):
            return rules
        if time.monotonic() > deadline:
            raise AssertionError(f"egress rules never showed {what}: {rules!r}")
        time.sleep(2)


def _is_probe_rule(rule: dict) -> bool:
    return (rule.get("IpProtocol") == "tcp" and rule.get("FromPort") == _PORT
            and rule.get("ToPort") == _PORT and rule.get("CidrIpv4") == _RANGE)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AuthorizeSecurityGroupEgress refuses a top-level FromPort beside valid IpPermissions as an
    unknown parameter and adds no rule; the same call without it adds exactly the permitted rule.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AuthorizeSecurityGroupEgress.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-egtop-")

    vpc_id = ec2.create_vpc(CidrBlock="10.52.0.0/16",
                            TagSpecifications=_tag_spec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))

    group_id = ec2.create_security_group(
        GroupName=name, Description="sim2real egress member form", VpcId=vpc_id,
        TagSpecifications=_tag_spec("security-group", name),
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=group_id),
                             "InvalidGroup.NotFound"))

    before = _wait_rules(ec2, group_id, lambda rules: len(rules) == 1, "the one default rule")
    default_id = before[0]["SecurityGroupRuleId"]

    permission = [{"IpProtocol": "tcp", "FromPort": _PORT, "ToPort": _PORT,
                   "IpRanges": [{"CidrIp": _RANGE}]}]

    got = _refusal(lambda: ec2.authorize_security_group_egress(
        GroupId=group_id, IpPermissions=permission, FromPort=_PORT,
    ))
    assert got == ("UnknownParameter", "The parameter FromPort is not recognized"), (
        f"a top-level FromPort beside IpPermissions answered {got!r}"
    )

    # The refused call added nothing: the group still holds only its default rule.
    after_refusal = _egress_rules(ec2, group_id)
    assert [r["SecurityGroupRuleId"] for r in after_refusal] == [default_id], (
        f"after the refused call the egress rules were {after_refusal!r}, expected only the default"
    )

    added = ec2.authorize_security_group_egress(GroupId=group_id, IpPermissions=permission)
    assert added["Return"] is True, f"the call without FromPort answered {added!r}"
    assert len(added["SecurityGroupRules"]) == 1, (
        f"one permission with one range must add one rule, got {added['SecurityGroupRules']!r}"
    )
    new_id = added["SecurityGroupRules"][0]["SecurityGroupRuleId"]

    rules = _wait_rules(ec2, group_id, lambda rs: len(rs) == 2, "the default and the added rule")
    by_id = {r["SecurityGroupRuleId"]: r for r in rules}
    assert set(by_id) == {default_id, new_id}, (
        f"egress rules are {sorted(by_id)!r}, expected the default and the added rule"
    )
    assert _is_probe_rule(by_id[new_id]), (
        f"the added rule reads back as {by_id[new_id]!r}, expected tcp {_PORT} to {_RANGE}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
