"""modify-security-group-rules-batch-with-unknown-rule-id-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-security-group-rules-batch-with-unknown-rule-id-rejected"
GROUP = "validation"
SERVICES = ["ec2"]

_VPC_CIDR = "10.65.0.0/16"
_CLIENTS = "10.65.32.0/20"
_NEVER_ISSUED = "sgr-0f00000000000000d"


def _code_and_message(call) -> tuple[str, str]:
    """The refusal ``call`` meets as (code, message); when it is accepted, raise with the answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the batch was expected to be refused, it returned {answer!r}")


def _cleanup(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _named(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name}]}]


def _new_vpc(ctx, ec2, **request) -> str:
    """CreateVpc, waiting a bounded time while VPCs of concurrent runs fill the Region's VPC quota."""
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(5.0, min(120.0, left - 120)))
    while True:
        try:
            return ec2.create_vpc(**request)["Vpc"]["VpcId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "VpcLimitExceeded" or time.monotonic() > deadline:
                raise
        time.sleep(2)

def _ports(ec2, group_id: str) -> dict[str, int]:
    pages = ec2.get_paginator("describe_security_group_rules").paginate(
        Filters=[{"Name": "group-id", "Values": [group_id]}]
    )
    return {
        rule["SecurityGroupRuleId"]: rule["FromPort"]
        for page in pages for rule in page["SecurityGroupRules"] if not rule["IsEgress"]
    }


def _terms(ec2, group_id: str) -> dict[str, tuple]:
    """Each inbound rule's (IpProtocol, FromPort, ToPort, CidrIpv4), keyed by rule id."""
    pages = ec2.get_paginator("describe_security_group_rules").paginate(
        Filters=[{"Name": "group-id", "Values": [group_id]}]
    )
    return {
        rule["SecurityGroupRuleId"]: (rule["IpProtocol"], rule["FromPort"], rule["ToPort"], rule.get("CidrIpv4"))
        for page in pages for rule in page["SecurityGroupRules"] if not rule["IsEgress"]
    }


def _poll_ports(ctx, ec2, group_id: str, want: dict[str, int]) -> dict[str, int]:
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60)))
    while True:
        seen = _ports(ec2, group_id)
        if seen == want or time.monotonic() > deadline:
            return seen
        time.sleep(2)


def _to_port(rule_id: str, port: int) -> dict:
    return {
        "SecurityGroupRuleId": rule_id,
        "SecurityGroupRule": {"IpProtocol": "tcp", "FromPort": port, "ToPort": port, "CidrIpv4": _CLIENTS},
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A ModifySecurityGroupRules batch holding one rule id that was never issued is refused whole:
    its valid update is not applied either, and the same batch with a real second rule id applies both.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-sgrbat-")

    vpc_id = _new_vpc(ctx, ec2, CidrBlock=_VPC_CIDR, TagSpecifications=_named("vpc", name))
    ctx.on_cleanup(_cleanup(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc_id), f"CreateVpc returned the VPC id {vpc_id!r}"
    group_id = ec2.create_security_group(
        GroupName=name, Description="sim2real batched rule updates", VpcId=vpc_id,
        TagSpecifications=_named("security-group", name),
    )["GroupId"]
    ctx.on_cleanup(_cleanup(lambda g=group_id: ec2.delete_security_group(GroupId=g), "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]+", group_id), f"CreateSecurityGroup returned the group id {group_id!r}"

    made = ec2.authorize_security_group_ingress(
        GroupId=group_id,
        IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": _CLIENTS}]},
            {"IpProtocol": "tcp", "FromPort": 25, "ToPort": 25, "IpRanges": [{"CidrIp": _CLIENTS}]},
        ],
    )["SecurityGroupRules"]
    ids = {rule["FromPort"]: rule["SecurityGroupRuleId"] for rule in made}
    assert sorted(ids) == [22, 25], f"AuthorizeSecurityGroupIngress returned rules for ports {sorted(ids)!r}"
    shell, mail = ids[22], ids[25]
    for rid in (shell, mail):
        assert re.fullmatch(r"sgr-[0-9a-f]+", rid), f"AuthorizeSecurityGroupIngress returned the rule id {rid!r}"
    assert shell != mail, "the two new inbound rules were issued the same rule id"
    assert _NEVER_ISSUED not in (shell, mail), "a new rule was issued the id the check treats as unknown"
    start = _poll_ports(ctx, ec2, group_id, {shell: 22, mail: 25})
    assert start == {shell: 22, mail: 25}, f"the two new rules read back as {start!r}"
    original = _terms(ec2, group_id)
    assert original == {shell: ("tcp", 22, 22, _CLIENTS), mail: ("tcp", 25, 25, _CLIENTS)}, (
        f"the two new rules read back as {original!r}"
    )

    got = _code_and_message(
        lambda: ec2.modify_security_group_rules(
            GroupId=group_id, SecurityGroupRules=[_to_port(shell, 2222), _to_port(_NEVER_ISSUED, 2525)]
        )
    )
    expected = (
        "InvalidSecurityGroupRuleId.NotFound",
        f"The security group rule ID '{_NEVER_ISSUED}' does not exist",
    )
    assert got == expected, f"a batch naming a never-issued rule id was refused with {got!r}"
    after = _terms(ec2, group_id)
    assert after == original, (
        f"the refused batch still changed the rules to {after!r} from {original!r}; its valid entry must not apply"
    )

    answer = ec2.modify_security_group_rules(
        GroupId=group_id, SecurityGroupRules=[_to_port(shell, 2222), _to_port(mail, 2525)]
    )
    assert answer["Return"] is True, f"the batch of two real rule ids answered {answer.get('Return')!r}"
    both = _poll_ports(ctx, ec2, group_id, {shell: 2222, mail: 2525})
    assert both == {shell: 2222, mail: 2525}, f"the accepted batch left the rules as {both!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
