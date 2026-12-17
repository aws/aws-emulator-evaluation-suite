"""security-group-egress-to-group-in-unpeered-vpc-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "security-group-egress-to-group-in-unpeered-vpc-rejected"
GROUP = "security-group-rules"
SERVICES = ["ec2"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless the code means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tagged(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name},
                                            {"Key": "Name", "Value": name}]}]


def _refusal(call) -> tuple:
    """``(code, message)`` of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _outbound_refs(ec2, group_id: str) -> list:
    group = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0]
    return [g["GroupId"] for p in group["IpPermissionsEgress"] for g in p["UserIdGroupPairs"]]


def _new_group(ctx, ec2, vpc_id: str, name: str) -> str:
    group_id = ec2.create_security_group(
        GroupName=name, Description="sim2real outbound reference", VpcId=vpc_id,
        TagSpecifications=_tagged("security-group", name))["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=group_id),
                             "InvalidGroup.NotFound"))
    return group_id


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An outbound rule may name a group only in its own VPC or a peered one: naming a group in an
    unpeered VPC is refused and adds nothing, while the same rule to a same-VPC group is accepted.

    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-sgxvpc-")

    home_vpc = ec2.create_vpc(CidrBlock="10.62.0.0/16",
                              TagSpecifications=_tagged("vpc", f"{name}-home"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=home_vpc), "InvalidVpcID.NotFound"))
    other_vpc = ec2.create_vpc(CidrBlock="10.63.0.0/16",
                               TagSpecifications=_tagged("vpc", f"{name}-other"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=other_vpc), "InvalidVpcID.NotFound"))

    neighbour = _new_group(ctx, ec2, home_vpc, f"{name}-neighbour")
    foreign = _new_group(ctx, ec2, other_vpc, f"{name}-foreign")
    # Created last so it is deleted first: its outbound rule holds the neighbour group.
    owner = _new_group(ctx, ec2, home_vpc, f"{name}-owner")

    def permission(group_id: str) -> list:
        return [{"IpProtocol": "tcp", "FromPort": 8443, "ToPort": 8443,
                 "UserIdGroupPairs": [{"GroupId": group_id}]}]

    code, message = _refusal(lambda: ec2.authorize_security_group_egress(
        GroupId=owner, IpPermissions=permission(foreign)))
    assert code == "InvalidGroup.NotFound", f"egress to a group in an unpeered VPC answered {code!r}"
    assert message == "You have specified two resources that belong to different networks.", (
        f"the refusal's message was {message!r}"
    )

    refs = _outbound_refs(ec2, owner)
    assert foreign not in refs, "the refused outbound reference was stored on the group anyway"

    accepted = ec2.authorize_security_group_egress(GroupId=owner, IpPermissions=permission(neighbour))
    assert accepted.get("Return") is True, f"same-VPC outbound reference Return was {accepted.get('Return')!r}"
    deadline = time.monotonic() + 60
    while neighbour not in (refs := _outbound_refs(ec2, owner)):
        if time.monotonic() > deadline:
            raise AssertionError(f"the accepted same-VPC reference never appeared; {len(refs)} refs")
        time.sleep(2)
    assert foreign not in refs, "the unpeered group appeared on the owner's outbound rules"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
