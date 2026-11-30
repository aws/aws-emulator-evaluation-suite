"""ec2mr-pip-multi-eni-instance-reports-every-private-ip."""

from __future__ import annotations

import ipaddress
import time

from behavioral_harness import tags

CHECK = "ec2mr-pip-multi-eni-instance-reports-every-private-ip"
GROUP = "private-ip-inventory"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An instance with two interfaces holds three private IPs, while its scalar PrivateIpAddress is
    only the primary interface's primary address; the Primary flags and address set agree with each
    other and the subnet CIDR.
    """

    tag = ctx.unique_name("sim2real-ec2mr-pip-")
    est = _estate(ctx, tag, "10.61.0.0/16", "10.61.1.0/28")
    ec2 = ctx.client("ec2")
    iid = _launch(ctx, est, tag)[0]

    # A barrier, not an optimisation: attach_network_interface against a `pending`
    # instance fails IncorrectState ("is not 'running' or 'stopped'"), which reads exactly like a
    # fidelity gap. Poll to running first.
    _poll_until(lambda: _one(ec2, iid)["State"]["Name"],
                lambda s: s == "running", timeout_s=420.0,
                description=f"instance {iid} reaches running before an interface is attached")

    eni = ec2.create_network_interface(
        SubnetId=est["subnet"], Groups=[est["sg"]], Description=f"{tag} second interface",
        SecondaryPrivateIpAddressCount=1,
        TagSpecifications=[{"ResourceType": "network-interface",
                           "Tags": [{"Key": "Name", "Value": tag}]}])["NetworkInterface"]
    nic = eni["NetworkInterfaceId"]
    ctx.on_cleanup(lambda: _detach_and_delete(ec2, nic))
    assert len(eni["PrivateIpAddresses"]) == 2, (
        f"the second interface was asked for one secondary address, so it should hold 2; got "
        f"{[a['PrivateIpAddress'] for a in eni['PrivateIpAddresses']]!r}"
    )
    ec2.attach_network_interface(NetworkInterfaceId=nic, InstanceId=iid, DeviceIndex=1)

    inst = _poll_until(lambda: _one(ec2, iid),
                       lambda i: len(i["NetworkInterfaces"]) == 2, timeout_s=240.0,
                       description=f"instance {iid} reports 2 network interfaces")
    nics = sorted(inst["NetworkInterfaces"], key=lambda n: n["Attachment"]["DeviceIndex"])
    assert [n["Attachment"]["DeviceIndex"] for n in nics] == [0, 1], (
        f"the instance should report device indexes [0, 1]; got "
        f"{[n['Attachment']['DeviceIndex'] for n in nics]!r}"
    )

    ips = _every_private_ip(inst)
    assert len(ips) == 3, (
        f"one interface with 1 address plus one with 2 makes 3 private IPs on {iid}; the instance "
        f"view reports {ips!r}"
    )
    scalar = inst["PrivateIpAddress"]
    assert scalar == nics[0]["PrivateIpAddresses"][0]["PrivateIpAddress"], (
        f"the instance's scalar PrivateIpAddress should be device index 0's primary "
        f"{nics[0]['PrivateIpAddresses'][0]['PrivateIpAddress']!r}; it reads {scalar!r}"
    )
    assert scalar in ips and len(ips) == 3, (
        f"the scalar field reports the single address {scalar!r} but the instance holds "
        f"{len(ips)} ({ips!r}) — an inventory built from the scalar field alone is incomplete, "
        f"which is the whole point of this cell"
    )
    for n in nics:
        prims = [a["PrivateIpAddress"] for a in n["PrivateIpAddresses"] if a["Primary"]]
        assert len(prims) == 1, (
            f"interface {n['NetworkInterfaceId']} at device index "
            f"{n['Attachment']['DeviceIndex']} reports {len(prims)} primary addresses: {prims!r}"
        )
        assert n["PrivateIpAddress"] == prims[0], (
            f"interface {n['NetworkInterfaceId']} scalar address {n['PrivateIpAddress']!r} is not "
            f"the address it flags Primary ({prims[0]!r})"
        )
    secondaries = [a["PrivateIpAddress"] for n in nics
                   for a in n["PrivateIpAddresses"] if not a["Primary"]]
    assert len(secondaries) == 1 and secondaries[0] in ips, (
        f"the attached interface's one secondary address must appear in the instance's address set; "
        f"secondaries={secondaries!r} set={ips!r}"
    )
    net = ipaddress.ip_network(est["cidr"])
    outside = [ip for ip in ips if ipaddress.ip_address(ip) not in net]
    assert outside == [], (
        f"every private address is allocated from the subnet CIDR {est['cidr']}; {outside!r} are not"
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
    """Delete one network resource, retrying while a dependency drains.

    A subnet holding a live ENI raises DependencyViolation and a VPC holding a subnet does the same,
    so a teardown that fires once loses the race against an instance that is still shutting down.
    Any other error is a real leak and must raise, not pass silently.
    """
    from botocore.exceptions import ClientError

    call = {"vpc": lambda: ec2.delete_vpc(VpcId=ident),
            "subnet": lambda: ec2.delete_subnet(SubnetId=ident),
            "sg": lambda: ec2.delete_security_group(GroupId=ident),
            "eni": lambda: ec2.delete_network_interface(NetworkInterfaceId=ident)}[kind]
    deadline = time.monotonic() + 150
    while True:
        try:
            call()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code:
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
    """Terminate and poll to `terminated`."""
    ec2.terminate_instances(InstanceIds=ids)
    deadline = time.monotonic() + 600
    while time.monotonic() < deadline:
        states = [i["State"]["Name"] for r in ec2.describe_instances(
            InstanceIds=ids)["Reservations"] for i in r["Instances"]]
        if all(s == "terminated" for s in states):
            return
        time.sleep(5)
    raise AssertionError(f"{ids!r} did not reach terminated within 600s")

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
    from botocore.exceptions import ClientError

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

    DeleteNetworkInterface on an attached interface fails InvalidParameterValue
    ("currently in use"), and a subnet holding the interface then fails DependencyViolation — so a
    one-shot delete leaks the interface AND the subnet AND the VPC above it.
    """
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + 300
    while time.monotonic() < deadline:
        try:
            eni = ec2.describe_network_interfaces(
                NetworkInterfaceIds=[nic])["NetworkInterfaces"][0]
        except ClientError as exc:
            if "NotFound" in exc.response["Error"]["Code"]:
                return
            raise
        att = eni.get("Attachment") or {}
        if att.get("AttachmentId") and att.get("Status") != "detached":
            try:
                ec2.detach_network_interface(AttachmentId=att["AttachmentId"], Force=True)
            except ClientError as exc:
                if "NotFound" not in exc.response["Error"]["Code"]:
                    raise
            time.sleep(5)
            continue
        if eni["Status"] == "available":
            _delete_net(ec2, "eni", nic)
            return
        time.sleep(5)
    raise AssertionError(f"interface {nic} never reached available; not deleted")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
