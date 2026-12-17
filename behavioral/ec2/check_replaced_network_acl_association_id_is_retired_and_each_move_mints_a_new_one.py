"""replaced-network-acl-association-id-is-retired-and-each-move-mints-a-new-one."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replaced-network-acl-association-id-is-retired-and-each-move-mints-a-new-one"
GROUP = "network-acl-association"
SERVICES = ["ec2"]

_ASSOC = re.compile(r"aclassoc-[0-9a-f]{8,17}")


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


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _until(read, done, what: str, budget_s: float = 60.0):
    """Read until ``done(value)`` holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _subnet_links(ec2, acl_id: str, subnet_id: str) -> list[str]:
    """Association ids that ACL ``acl_id`` holds for ``subnet_id``."""
    acl = ec2.describe_network_acls(NetworkAclIds=[acl_id])["NetworkAcls"][0]
    return [a["NetworkAclAssociationId"] for a in acl["Associations"] if a["SubnetId"] == subnet_id]


def _tagged(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                            {"Key": "sim2real", "Value": "nacl-assoc-retire"}]}]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Each ACL move gives the subnet a fresh association id and retires the one it replaced,
    so a later replace naming the retired id is refused; the vacated custom ACL then deletes.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-naclmove-")

    vpc_id = ec2.create_vpc(CidrBlock="10.83.0.0/16",
                            TagSpecifications=_tagged("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    _until(lambda: ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0]["State"],
           lambda s: s == "available", "VPC available")

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z.get("ZoneType", "availability-zone") == "availability-zone")
    assert zones, f"no available Availability Zone in {ctx.region!r}"
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.83.4.0/24", AvailabilityZone=zones[0],
                                  TagSpecifications=_tagged("subnet", name))["Subnet"]["SubnetId"]

    custom_id = ec2.create_network_acl(
        VpcId=vpc_id, TagSpecifications=_tagged("network-acl", name))["NetworkAcl"]["NetworkAclId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_network_acl(NetworkAclId=custom_id),
                             "InvalidNetworkAclID.NotFound"))
    # The subnet is deleted before the ACL, so the ACL is never still associated at its delete.
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                             "InvalidSubnetID.NotFound"))

    default_acl = _until(
        lambda: ec2.describe_network_acls(Filters=[
            {"Name": "vpc-id", "Values": [vpc_id]},
            {"Name": "default", "Values": ["true"]}])["NetworkAcls"],
        lambda acls: len(acls) == 1 and any(
            a["SubnetId"] == subnet_id for a in acls[0]["Associations"]),
        "new subnet listed on the VPC's default ACL")[0]
    default_id = default_acl["NetworkAclId"]
    first = [a["NetworkAclAssociationId"] for a in default_acl["Associations"]
             if a["SubnetId"] == subnet_id]
    assert len(first) == 1 and _ASSOC.fullmatch(first[0]), (
        f"default ACL holds association ids {first!r} for the new subnet, expected one aclassoc- id")
    first_id = first[0]

    second_id = ec2.replace_network_acl_association(
        AssociationId=first_id, NetworkAclId=custom_id)["NewAssociationId"]
    assert _ASSOC.fullmatch(second_id or ""), f"NewAssociationId {second_id!r} is not an aclassoc- id"
    assert second_id != first_id, "the move onto the custom ACL kept the replaced association id"
    links = _until(lambda: _subnet_links(ec2, custom_id, subnet_id),
                   lambda ids: ids == [second_id], "custom ACL listing the new association")
    assert links == [second_id], f"custom ACL lists {links!r} for the subnet"
    left = _until(lambda: _subnet_links(ec2, default_id, subnet_id), lambda ids: ids == [],
                  "default ACL dropping the subnet")
    assert left == [], f"default ACL still lists {left!r} for the moved subnet"

    code, message = _refusal(lambda: ec2.replace_network_acl_association(
        AssociationId=first_id, NetworkAclId=default_id))
    assert (code, message) == ("InvalidAssociationID.NotFound",
                               f"The association ID '{first_id}' does not exist"), (
        f"replacing through the retired association id gave {(code, message)!r}")
    still = _subnet_links(ec2, custom_id, subnet_id)
    assert still == [second_id], f"the refused replace changed the custom ACL's links to {still!r}"

    third_id = ec2.replace_network_acl_association(
        AssociationId=second_id, NetworkAclId=default_id)["NewAssociationId"]
    assert _ASSOC.fullmatch(third_id or ""), f"NewAssociationId {third_id!r} is not an aclassoc- id"
    assert third_id not in (first_id, second_id), (
        "moving back onto the default ACL reused an association id the subnet held before")
    back = _until(lambda: _subnet_links(ec2, default_id, subnet_id),
                  lambda ids: ids == [third_id], "default ACL listing the restored association")
    assert back == [third_id], f"default ACL lists {back!r} for the subnet"

    code, message = _refusal(lambda: ec2.replace_network_acl_association(
        AssociationId=second_id, NetworkAclId=custom_id))
    assert (code, message) == ("InvalidAssociationID.NotFound",
                               f"The association ID '{second_id}' does not exist"), (
        f"replacing through the second retired association id gave {(code, message)!r}")

    _until(lambda: _subnet_links(ec2, custom_id, subnet_id), lambda ids: ids == [],
           "custom ACL dropping the subnet")
    ec2.delete_network_acl(NetworkAclId=custom_id)
    code, message = _refusal(lambda: ec2.describe_network_acls(NetworkAclIds=[custom_id]))
    assert (code, message) == ("InvalidNetworkAclID.NotFound",
                               f"The networkAcl ID '{custom_id}' does not exist"), (
        f"reading the deleted custom ACL gave {(code, message)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
