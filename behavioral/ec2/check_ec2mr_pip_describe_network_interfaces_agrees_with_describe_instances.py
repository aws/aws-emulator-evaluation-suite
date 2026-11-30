"""ec2mr-pip-describe-network-interfaces-agrees-with-describe-instances."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2mr-pip-describe-network-interfaces-agrees-with-describe-instances"
GROUP = "private-ip-inventory"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeNetworkInterfaces and DescribeInstances report the same address set and interface ids.

    An emulator that implements one operation and derives the other badly answers differently
    depending on which route the caller took, even though both project the same underlying state.
    """

    tag = ctx.unique_name("sim2real-ec2mr-pip-")
    est = _estate(ctx, tag, "10.61.0.0/16", "10.61.1.0/28")
    ec2 = ctx.client("ec2")
    iid = _launch(ctx, est, tag)[0]
    _poll_until(lambda: _one(ec2, iid)["State"]["Name"], lambda s: s == "running",
                timeout_s=420.0, description=f"{iid} running")

    eni = ec2.create_network_interface(
        SubnetId=est["subnet"], Groups=[est["sg"]], Description=f"{tag} second interface",
        SecondaryPrivateIpAddressCount=1)["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(lambda: _detach_and_delete(ec2, eni))
    ec2.attach_network_interface(NetworkInterfaceId=eni, InstanceId=iid, DeviceIndex=1)
    inst = _poll_until(lambda: _one(ec2, iid), lambda i: len(i["NetworkInterfaces"]) == 2,
                       timeout_s=240.0, description=f"{iid} reports 2 interfaces")

    from_instances = _every_private_ip(inst)
    assert len(from_instances) == 3, (
        f"the instance view should report 3 private IPs; got {from_instances!r}"
    )

    enis = _all_enis(ec2, [{"Name": "attachment.instance-id", "Values": [iid]}])
    assert len(enis) == 2, (
        f"DescribeNetworkInterfaces filtered on attachment.instance-id={iid} should return the 2 "
        f"attached interfaces; got {[e['NetworkInterfaceId'] for e in enis]!r}"
    )
    from_enis = sorted({a["PrivateIpAddress"] for e in enis for a in e["PrivateIpAddresses"]})
    assert from_enis == from_instances, (
        f"the two routes disagree: DescribeNetworkInterfaces reports {from_enis!r}, "
        f"DescribeInstances reports {from_instances!r}"
    )
    assert {e["NetworkInterfaceId"] for e in enis} == {
        n["NetworkInterfaceId"] for n in inst["NetworkInterfaces"]}, (
        f"the interface IDs disagree: {sorted(e['NetworkInterfaceId'] for e in enis)!r} vs "
        f"{sorted(n['NetworkInterfaceId'] for n in inst['NetworkInterfaces'])!r}"
    )
    for e in enis:
        assert e["Attachment"]["InstanceId"] == iid, (
            f"interface {e['NetworkInterfaceId']} is attached to "
            f"{e['Attachment'].get('InstanceId')!r}, not to {iid!r}"
        )
        assert e["Status"] == "in-use", (
            f"an attached interface reads Status 'in-use'; {e['NetworkInterfaceId']} reads "
            f"{e['Status']!r}"
        )


def _poll_until(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")

def _usable_azs(ec2, want: str = "t3.micro") -> list[str]:
    """The available AZs that actually offer `want`.

    Both reads are needed: describe_instance_type_offerings never reports zone state, and
    describe_availability_zones says nothing about instance types. AZ names are per-account aliases
    for different physical zones, and not every zone offers every instance type.
    """
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [want]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, (
        f"no available AZ in region {ec2.meta.region_name!r} offers {want!r}; this region cannot "
        f"run the check"
    )
    return usable

def _al2023_ami(ec2) -> str:
    """The newest available Amazon-owned AL2023 x86_64 image in this client's region.

    Read out of EC2 rather than the SSM public parameter so the check depends on one service, and
    derived rather than pinned because an AMI id is region-scoped and rotates.
    """
    imgs = ec2.describe_images(
        Owners=["amazon"],
        Filters=[{"Name": "name", "Values": ["al2023-ami-2*-kernel-6.1-x86_64"]},
                 {"Name": "state", "Values": ["available"]},
                 {"Name": "architecture", "Values": ["x86_64"]}])["Images"]
    assert imgs, f"no available AL2023 x86_64 image in region {ec2.meta.region_name!r}"
    return max(imgs, key=lambda i: i["CreationDate"])["ImageId"]

def _delete_net(ec2, kind: str, ident: str) -> None:
    """Delete one network resource, retrying while a dependency drains; raises if it never clears.

    A subnet holding a live ENI raises DependencyViolation and a VPC holding a subnet does the same,
    so a teardown that fires once loses the race against an instance that is still shutting down.
    """
    call = {"vpc": lambda: ec2.delete_vpc(VpcId=ident),
            "subnet": lambda: ec2.delete_subnet(SubnetId=ident),
            "sg": lambda: ec2.delete_security_group(GroupId=ident),
            "eni": lambda: ec2.delete_network_interface(NetworkInterfaceId=ident)}[kind]
    not_found = {"vpc": "InvalidVpcID.NotFound", "subnet": "InvalidSubnetID.NotFound",
                 "sg": "InvalidGroup.NotFound", "eni": "InvalidNetworkInterfaceID.NotFound"}[kind]
    deadline = time.monotonic() + 150
    while True:
        try:
            call()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == not_found:
                return
            if code != "DependencyViolation" or time.monotonic() >= deadline:
                raise
            time.sleep(5)

def _estate(ctx, tag: str, vpc_cidr: str, sub_cidr: str, *, region: str | None = None) -> dict:
    """A VPC, one subnet in a DERIVED availability zone, and one security group.

    Each cleanup is registered immediately after the create it undoes, so LIFO tears the estate down
    in reverse dependency order (security group, then subnet, then VPC) even if an assertion below
    fails.
    """
    ec2 = ctx.client("ec2", region=region)
    tspec = [{"Key": "Name", "Value": tag}, {"Key": "sim2real", "Value": "ec2-multiregion"}]
    vpc = ec2.create_vpc(CidrBlock=vpc_cidr, TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tspec}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "vpc", vpc))
    az = _usable_azs(ec2)[0]
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock=sub_cidr, AvailabilityZone=az,
                               TagSpecifications=[{"ResourceType": "subnet",
                                                   "Tags": tspec}])["Subnet"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "subnet", subnet["SubnetId"]))
    sg = ec2.create_security_group(GroupName=ctx.unique_name("sim2real-ec2mr-sg-"),
                                   Description=f"{tag} security group", VpcId=vpc)["GroupId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "sg", sg))
    return {"ec2": ec2, "vpc": vpc, "subnet": subnet["SubnetId"], "subnet_obj": subnet,
            "sg": sg, "az": az, "cidr": sub_cidr, "region": region}

def _launch(ctx, est: dict, tag: str, count: int = 1) -> list[str]:
    """Launch `count` t3.micro instances into the estate, cleanup registered before we assert.

    The terminate-and-wait is registered immediately: a subnet cannot be deleted while an instance
    still holds an interface in it, so the wait is part of the teardown rather than an optimisation.
    """
    ec2 = ctx.client("ec2", region=est["region"])
    resp = ec2.run_instances(
        ImageId=_al2023_ami(ec2), InstanceType="t3.micro", MinCount=count, MaxCount=count,
        SubnetId=est["subnet"], SecurityGroupIds=[est["sg"]],
        TagSpecifications=[{"ResourceType": "instance", "Tags": [
            {"Key": "Name", "Value": tag}, {"Key": "sim2real", "Value": "ec2-multiregion"}]}])
    ids = [i["InstanceId"] for i in resp["Instances"]]
    ctx.on_cleanup(lambda: _terminate_and_wait(ec2, ids))
    assert len(ids) == count, f"asked RunInstances for {count} instances, got {ids!r}"
    return ids


def _terminate_and_wait(ec2, ids: list[str]) -> None:
    """Terminate and poll to `terminated`, raising if it never gets there."""
    ec2.terminate_instances(InstanceIds=ids)
    deadline = time.monotonic() + 600
    while True:
        states = [i["State"]["Name"] for r in ec2.describe_instances(
            InstanceIds=ids)["Reservations"] for i in r["Instances"]]
        if all(s == "terminated" for s in states):
            return
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"{ids!r} did not reach terminated within 600s; last states {states!r}"
            )
        time.sleep(5)

def _all_enis(ec2, filters) -> list[dict]:
    """Every matching network interface, paginated."""
    out: list[dict] = []
    for page in ec2.get_paginator("describe_network_interfaces").paginate(Filters=filters):
        out.extend(page["NetworkInterfaces"])
    return out

def _every_private_ip(instance: dict) -> list[str]:
    """Every private IPv4 the instance holds, across all of its interfaces."""
    return sorted({a["PrivateIpAddress"] for nic in instance["NetworkInterfaces"]
                   for a in nic["PrivateIpAddresses"]})

def _one(ec2, iid: str) -> dict:
    """The one instance with this ID, in THIS client's region.

    * A BOUNDED retry on InvalidInstanceID.NotFound: DescribeInstances can briefly fail to resolve
      an ID RunInstances just returned; the window is bounded so an absent instance still fails.
    * The cardinality check: DescribeInstances nests instances under reservations, so exactly one
      reservation holding exactly one instance is required for one ID.
    """
    deadline = time.monotonic() + 60
    while True:
        try:
            res = ec2.describe_instances(InstanceIds=[iid])["Reservations"]
            break
        except ClientError as exc:
            if (exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound"
                    or time.monotonic() >= deadline):
                raise
            time.sleep(2)
    flat = [i for r in res for i in r["Instances"]]
    assert len(flat) == 1, (
        f"DescribeInstances(InstanceIds=[{iid!r}]) must describe exactly one instance; it returned "
        f"{len(flat)} across {len(res)} reservation(s)"
    )
    return flat[0]

def _detach_and_delete(ec2, nic: str) -> None:
    """Detach the interface if it is attached, wait for `available`, then delete it.

    Raises if the interface never reaches a deletable state: delete_network_interface on
    an attached interface fails InvalidParameterValue ("currently in use"), and a subnet holding the
    interface then fails DependencyViolation — so a one-shot delete leaks the interface AND the
    subnet AND the VPC above it.
    """
    deadline = time.monotonic() + 300
    while True:
        if time.monotonic() >= deadline:
            raise AssertionError(f"interface {nic} never reached available for deletion")
        try:
            eni = ec2.describe_network_interfaces(
                NetworkInterfaceIds=[nic])["NetworkInterfaces"][0]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidNetworkInterfaceID.NotFound":
                return
            raise
        att = eni.get("Attachment") or {}
        if att.get("AttachmentId") and att.get("Status") != "detached":
            try:
                ec2.detach_network_interface(AttachmentId=att["AttachmentId"], Force=True)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "InvalidAttachmentID.NotFound":
                    raise
            time.sleep(5)
            continue
        if eni["Status"] == "available":
            _delete_net(ec2, "eni", nic)
            return
        time.sleep(5)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
