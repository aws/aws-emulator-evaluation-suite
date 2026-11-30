"""ec2mr-usg-referenced-sg-is-unattached-yet-used."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ec2mr-usg-referenced-sg-is-unattached-yet-used"
GROUP = 'security-group-usage-derivation'
SERVICES = ['ec2']


def _tagspec(kind: str) -> list[dict]:
    """Tag at create, in the same call: an EC2 resource's only cleanup handle is its tag."""
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": "ec2mr-usg"}]}]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A security group referenced by another group's rule is used while attached to no ENI.

    The ENI view finds nothing; the ip-permission.group-id filter finds exactly the referrer.
    """
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(CidrBlock="10.71.0.0/16", TagSpecifications=_tagspec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: ec2.delete_vpc(VpcId=vpc))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc], WaiterConfig={"Delay": 2, "MaxAttempts": 300})

    referenced = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-usg-referenced-"),
        Description="the group that another groups rule points at", VpcId=vpc,
        TagSpecifications=_tagspec("security-group"),
    )["GroupId"]
    ctx.on_cleanup(lambda: ec2.delete_security_group(GroupId=referenced))

    referrer = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-usg-referrer-"),
        Description="holds an ingress rule naming the referenced group", VpcId=vpc,
        TagSpecifications=_tagspec("security-group"),
    )["GroupId"]
    ctx.on_cleanup(lambda: ec2.delete_security_group(GroupId=referrer))

    # The reference itself. Registered before the rule so teardown revokes it first: a group
    # cannot be deleted while another group's rule still names it.
    perm = {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
            "UserIdGroupPairs": [{"GroupId": referenced}]}
    ctx.on_cleanup(
        lambda: ec2.revoke_security_group_ingress(GroupId=referrer, IpPermissions=[perm])
    )
    ec2.authorize_security_group_ingress(GroupId=referrer, IpPermissions=[perm])

    # View 1 — ENI attachment.
    enis = ec2.describe_network_interfaces(
        Filters=[{"Name": "group-id", "Values": [referenced]}]
    )["NetworkInterfaces"]
    assert enis == [], (
        f"the referenced group {referenced!r} is attached to {len(enis)} ENI(s) "
        f"{[e['NetworkInterfaceId'] for e in enis]!r}; this check requires it unattached, because "
        f"the whole point is that the ENI view alone calls it unused"
    )

    # View 2 — another group's rule. The reference the ENI view cannot see.
    referring = ec2.describe_security_groups(
        Filters=[{"Name": "ip-permission.group-id", "Values": [referenced]}]
    )["SecurityGroups"]
    referring_ids = sorted(g["GroupId"] for g in referring)
    assert referring_ids == [referrer], (
        f"ip-permission.group-id={referenced!r} matched {referring_ids!r}, expected exactly "
        f"[{referrer!r}] — the filter must find the group whose RULE names it, not the group itself"
    )

    # The rule really carries the group pair, not a CIDR the emulator substituted.
    pairs = [p for g in referring for p in g.get("IpPermissions", [])
             for p in p.get("UserIdGroupPairs", [])]
    assert [p["GroupId"] for p in pairs] == [referenced], (
        f"the referrer's UserIdGroupPairs are {[p.get('GroupId') for p in pairs]!r}, expected "
        f"exactly [{referenced!r}] — a group reference must survive as a group reference"
    )

    # Positive control: the referrer itself is named by nobody, so the same filter is empty.
    # Without this, an emulator returning every group for any ip-permission.group-id value passes.
    unreferenced = ec2.describe_security_groups(
        Filters=[{"Name": "ip-permission.group-id", "Values": [referrer]}]
    )["SecurityGroups"]
    assert unreferenced == [], (
        f"ip-permission.group-id={referrer!r} matched "
        f"{[g['GroupId'] for g in unreferenced]!r}, expected [] — no rule names the referrer, so "
        f"the filter must distinguish a referenced group from an unreferenced one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
