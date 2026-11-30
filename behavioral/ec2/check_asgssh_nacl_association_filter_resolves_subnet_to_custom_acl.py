"""asgssh-nacl-association-filter-resolves-subnet-to-custom-acl."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asgssh-nacl-association-filter-resolves-subnet-to-custom-acl"
GROUP = "derived-lookup"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Replacing a subnet's ACL association moves it, and association.subnet-id follows the move.

    Asserts the state transition across both ACLs: the subnet leaves the default ACL, lands on
    the custom one under the new association id, and the superseded id is rejected afterward.
    """
    ec2 = ctx.client("ec2")
    vpc = _vpc(ctx, ec2, "10.80.0.0/16")
    az = _usable_az(ec2)
    subnet = _subnet(ctx, ec2, vpc, "10.80.1.0/24", az)
    sibling = _subnet(ctx, ec2, vpc, "10.80.2.0/24", az)
    acl_id = _nacl(ctx, ec2, vpc)
    _ssh_fault_entries(ec2, acl_id)

    before = _default_acl(ec2, vpc)
    old = [a["NetworkAclAssociationId"] for a in before["Associations"] if a["SubnetId"] == subnet]
    assert len(old) == 1, f"the new subnet starts on the default ACL; associations {old!r}"
    new = _associate(ctx, ec2, vpc, subnet, acl_id)
    assert new != old[0], f"a replacement mints a new association id; both are {new!r}"

    hits = _acl_for_subnet(ec2, subnet, acl_id)
    assert hits == [acl_id], (
        f"association.subnet-id={subnet} should resolve to exactly {acl_id!r}; got {hits!r}")
    custom = ec2.describe_network_acls(NetworkAclIds=[acl_id])["NetworkAcls"][0]
    assocs = [(a["NetworkAclAssociationId"], a["SubnetId"]) for a in custom["Associations"]]
    assert assocs == [(new, subnet)], f"the custom ACL should carry only {new!r}; got {assocs!r}"

    after = _default_acl(ec2, vpc)
    on_default = sorted(a["SubnetId"] for a in after["Associations"])
    assert on_default == [sibling], (
        f"only the untouched sibling subnet stays on the default ACL; got {on_default!r}")
    rule50 = [e for e in custom["Entries"] if e["RuleNumber"] == 50 and not e["Egress"]]
    assert [(e["RuleAction"], e.get("PortRange")) for e in rule50] == [
        ("deny", {"From": 22, "To": 22})], f"the resolved ACL's rule 50 reads {rule50!r}"

    code, message = _error(lambda: ec2.replace_network_acl_association(
        AssociationId=old[0], NetworkAclId=acl_id))
    assert code == "InvalidAssociationID.NotFound", (
        f"the superseded association {old[0]!r} must no longer resolve; got {code!r}")
    assert message == f"The association ID '{old[0]}' does not exist", (
        f"unexpected InvalidAssociationID.NotFound message {message!r}")


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, so there is no error code")


def _tagspec(resource_type: str, name: str) -> list[dict]:
    """Tag at CREATE, in the same call."""
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "sim2real", "Value": "asgssh"}, {"Key": "Name", "Value": name}]}]


def _teardown(fn, what: str, *, timeout_s: float = 180.0) -> None:
    """Run one delete for on_cleanup: retry a dependency that is still draining.

    A NotFound counts as done; `ctx.run_cleanups` collects and raises any other failure, so this
    never swallows one.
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
                raise RuntimeError(f"{what}: {code}: {exc}") from exc
        time.sleep(5.0)


def _vpc(ctx, ec2, cidr: str) -> str:
    """A tagged VPC of our own, deleted last (every child registers its cleanup after this one)."""
    name = ctx.unique_name("sim2real-asgssh-vpc-")
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_tagspec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}"))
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
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_subnet(SubnetId=sid), f"subnet {sid}"))
    return sid


def _nacl(ctx, ec2, vpc: str) -> str:
    name = ctx.unique_name("sim2real-asgssh-nacl-")
    acl = ec2.create_network_acl(VpcId=vpc, TagSpecifications=_tagspec("network-acl", name))
    acl_id = acl["NetworkAcl"]["NetworkAclId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_network_acl(NetworkAclId=acl_id),
                                     f"network acl {acl_id}"))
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
        lambda: ec2.replace_network_acl_association(AssociationId=new, NetworkAclId=default_id),
        f"subnet {subnet} back onto the default ACL"))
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
