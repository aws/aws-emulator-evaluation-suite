"""asgssh-nacl-delete-while-associated-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asgssh-nacl-delete-while-associated-rejected"
GROUP = "negative-boundary"
SERVICES = ["ec2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Deleting a network ACL that still holds a subnet's association is refused with
    DependencyViolation, leaving both the ACL and the subnet's association intact; moving the
    subnet back onto the default ACL first lets the identical delete succeed."""
    ec2 = ctx.client("ec2")
    vpc = _vpc(ctx, ec2, "10.80.0.0/16")
    subnet = _subnet(ctx, ec2, vpc, "10.80.1.0/24", _usable_az(ec2))
    acl_id = _nacl(ctx, ec2, vpc)
    _ssh_fault_entries(ec2, acl_id)
    new = _associate(ctx, ec2, vpc, subnet, acl_id)

    code, message = _error(lambda: ec2.delete_network_acl(NetworkAclId=acl_id))
    assert (code, message) == (
        "DependencyViolation", f"The networkAcl '{acl_id}' has dependencies and cannot be deleted."), (
        f"deleting an ACL that still holds {subnet} must be refused; got {(code, message)!r}")
    still = ec2.describe_network_acls(NetworkAclIds=[acl_id])["NetworkAcls"][0]["Associations"]
    assert [(a["NetworkAclAssociationId"], a["SubnetId"]) for a in still] == [(new, subnet)], (
        f"the refused delete must leave the association intact; got {still!r}")

    # Repair the one thing — move the subnet back to the default ACL — and the delete goes through.
    default_id = _default_acl(ec2, vpc)["NetworkAclId"]
    ec2.replace_network_acl_association(AssociationId=new, NetworkAclId=default_id)
    deadline = time.monotonic() + 60.0
    while True:  # the ACL's view of the replaced association can lag by seconds
        code, message = _absent(lambda: ec2.delete_network_acl(NetworkAclId=acl_id))
        if code != "DependencyViolation" or time.monotonic() > deadline:
            break
        time.sleep(3.0)
    assert code == "<succeeded>", f"after the repair the delete must succeed; got {(code, message)!r}"
    gone_deadline = time.monotonic() + 60.0
    while True:
        code, message = _absent(lambda: ec2.describe_network_acls(NetworkAclIds=[acl_id]))
        if code == "InvalidNetworkAclID.NotFound" or time.monotonic() > gone_deadline:
            break
        time.sleep(3.0)
    assert (code, message) == (
        "InvalidNetworkAclID.NotFound", f"The networkAcl ID '{acl_id}' does not exist"), (
        f"after the repair the ACL should be gone; describing it returned {(code, message)!r}")
    home = _acl_for_subnet(ec2, subnet, default_id)
    assert home == [default_id], f"{subnet} should be back on the default ACL; got {home!r}"


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, so there is no error")


def _absent(fn) -> tuple[str, str]:
    """The (code, message) fn() raises, or ("<succeeded>", "") when it succeeds — for an ABSENCE poll."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    return "<succeeded>", ""


def _tagspec(resource_type: str, name: str) -> list[dict]:
    """Tag at CREATE, in the same call."""
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "sim2real", "Value": "asgssh"}, {"Key": "Name", "Value": name}]}]


def _teardown(fn, *, timeout_s: float = 180.0) -> None:
    """Run one delete for on_cleanup: retry a dependency that is still draining; raise otherwise.

    A NotFound counts as done. Anything else, or a dependency that never drains by the deadline,
    raises so the runner records the leak rather than losing it silently.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code or code == "NoSuchEntity":
                return
            retryable = code in ("DependencyViolation", "InvalidNetworkInterface.InUse",
                                 "DeleteConflict", "ResourceInUse", "ScalingActivityInProgress")
            if not retryable or time.monotonic() > deadline:
                raise
        time.sleep(5.0)


def _vpc(ctx, ec2, cidr: str) -> str:
    """A tagged VPC of our own, deleted last (every child registers its cleanup after this one)."""
    name = ctx.unique_name("sim2real-asgssh-vpc-")
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_tagspec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_vpc(VpcId=vpc)))
    return vpc


def _usable_az(ec2, instance_type: str = "t3.micro") -> str:
    """An available AZ that offers the instance type — never a literal, never left to chance."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available AZ offers {instance_type!r}; offerings were {sorted(offered)!r}"
    return usable[0]


def _subnet(ctx, ec2, vpc: str, cidr: str, az: str) -> str:
    name = ctx.unique_name("sim2real-asgssh-subnet-")
    sid = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=az,
                            TagSpecifications=_tagspec("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_subnet(SubnetId=sid)))
    return sid


def _nacl(ctx, ec2, vpc: str) -> str:
    name = ctx.unique_name("sim2real-asgssh-nacl-")
    acl = ec2.create_network_acl(VpcId=vpc, TagSpecifications=_tagspec("network-acl", name))
    acl_id = acl["NetworkAcl"]["NetworkAclId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_network_acl(NetworkAclId=acl_id)))
    return acl_id


def _ssh_fault_entries(ec2, acl_id: str, deny_rule: int = 50) -> None:
    """The scenario's NACL: deny inbound tcp/22 at `deny_rule`, allow all at 100, allow all out."""
    ec2.create_network_acl_entry(NetworkAclId=acl_id, RuleNumber=deny_rule, Protocol="6",
                                 RuleAction="deny", Egress=False, CidrBlock="0.0.0.0/0",
                                 PortRange={"From": 22, "To": 22})
    ec2.create_network_acl_entry(NetworkAclId=acl_id, RuleNumber=100, Protocol="-1",
                                 RuleAction="allow", Egress=False, CidrBlock="0.0.0.0/0")
    ec2.create_network_acl_entry(NetworkAclId=acl_id, RuleNumber=100, Protocol="-1",
                                 RuleAction="allow", Egress=True, CidrBlock="0.0.0.0/0")


def _default_acl(ec2, vpc: str) -> dict:
    acls = ec2.describe_network_acls(Filters=[{"Name": "vpc-id", "Values": [vpc]},
                                              {"Name": "default", "Values": ["true"]}])["NetworkAcls"]
    assert len(acls) == 1, f"a VPC has exactly one default network ACL; {vpc} reports {acls!r}"
    return acls[0]


def _associate(ctx, ec2, vpc: str, subnet: str, acl_id: str) -> str:
    """Move `subnet` onto `acl_id` (what CDK's NetworkAcl subnetSelection does); return the new id.

    The cleanup moves it back to the default ACL BY THE NEW ASSOCIATION ID, so the custom ACL is
    deletable — an ACL with an association refuses DeleteNetworkAcl with DependencyViolation, and
    the association.subnet-id filter is eventually consistent, so it is no handle for a teardown.
    """
    default_id = _default_acl(ec2, vpc)["NetworkAclId"]
    old = _subnet_association(ec2, default_id, subnet)
    new = ec2.replace_network_acl_association(AssociationId=old,
                                              NetworkAclId=acl_id)["NewAssociationId"]
    ctx.on_cleanup(lambda: _teardown(
        lambda: ec2.replace_network_acl_association(AssociationId=new, NetworkAclId=default_id)))
    return new


def _subnet_association(ec2, acl_id: str, subnet: str) -> str:
    """The association id tying `subnet` to `acl_id`, read off the ACL itself (not the filter)."""
    acl = ec2.describe_network_acls(NetworkAclIds=[acl_id])["NetworkAcls"][0]
    ids = [a["NetworkAclAssociationId"] for a in acl["Associations"] if a["SubnetId"] == subnet]
    assert len(ids) == 1, f"{subnet} should have exactly one association on {acl_id}; got {ids!r}"
    return ids[0]


def _acl_for_subnet(ec2, subnet: str, want: str) -> list[str]:
    """The ACL ids association.subnet-id resolves `subnet` to, polled until it reads `want`.

    The filter is eventually consistent: for seconds after ReplaceNetworkAclAssociation it still
    resolves to the previous ACL. The poll exits on convergence OR the deadline and returns the
    last read, so the caller's equality assertion is what grades it.
    """
    deadline = time.monotonic() + 120.0
    while True:
        got = [a["NetworkAclId"] for a in ec2.describe_network_acls(
            Filters=[{"Name": "association.subnet-id", "Values": [subnet]}])["NetworkAcls"]]
        if got == [want] or time.monotonic() > deadline:
            return got
        time.sleep(3.0)

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
