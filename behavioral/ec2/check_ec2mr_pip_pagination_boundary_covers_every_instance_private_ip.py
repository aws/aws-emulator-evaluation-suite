"""ec2mr-pip-pagination-boundary-covers-every-instance-private-ip."""

from __future__ import annotations

import ipaddress
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2mr-pip-pagination-boundary-covers-every-instance-private-ip"
GROUP = "private-ip-inventory"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A paginated describe_instances walk at the MaxResults boundary carries a multi-interface
    instance's full private-IP set intact, regardless of which page it lands on.
    """

    tag = ctx.unique_name("sim2real-ec2mr-pip-")
    est = _estate(ctx, tag, "10.61.0.0/16", "10.61.1.0/26")
    ec2 = ctx.client("ec2")
    ids = _launch(ctx, est, tag, count=6)
    assert len(set(ids)) == 6, f"RunInstances returned duplicate instance IDs: {ids!r}"

    _poll_until(
        lambda: _all_instances(ec2, [{"Name": "vpc-id", "Values": [est["vpc"]]}]),
        lambda xs: {i["InstanceId"] for i in xs} == set(ids)
                   and all(i["State"]["Name"] == "running" for i in xs),
        timeout_s=240.0, description=f"all 6 instances reach running in the enumeration of {est['vpc']}")

    multi_id = ids[-1]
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
    ec2.attach_network_interface(NetworkInterfaceId=nic, InstanceId=multi_id, DeviceIndex=1)
    _poll_until(lambda: len(_one(ec2, multi_id)["NetworkInterfaces"]),
                lambda n: n == 2, timeout_s=240.0,
                description=f"instance {multi_id} reports 2 network interfaces")

    assert ec2.can_paginate("describe_instances") is True, (
        f"describe_instances must be paginable before a MaxResults walk means anything; "
        f"can_paginate returned {ec2.can_paginate('describe_instances')!r}"
    )
    seen: dict = {}
    pages = []
    for page in ec2.get_paginator("describe_instances").paginate(
            Filters=[{"Name": "vpc-id", "Values": [est["vpc"]]}],
            PaginationConfig={"PageSize": 5}):
        page_ids = []
        for r in page["Reservations"]:
            for i in r["Instances"]:
                page_ids.append(i["InstanceId"])
                seen[i["InstanceId"]] = i
        pages.append(page_ids)
    assert len(pages) >= 2, (
        f"6 instances at a page size of 5 must span at least 2 pages; the walk returned "
        f"{len(pages)} page(s) of sizes {[len(p) for p in pages]!r}"
    )
    flat = [i for p in pages for i in p]
    assert len(flat) == len(set(flat)) == 6, (
        f"the paginated walk must yield each of the 6 instances exactly once; it yielded "
        f"{len(flat)} entries covering {len(set(flat))} distinct IDs: {flat!r}"
    )
    assert set(flat) == set(ids), (
        f"the paginated walk covered {sorted(set(flat))!r}, expected {sorted(ids)!r}"
    )

    multi = seen[multi_id]
    assert len(multi["NetworkInterfaces"]) == 2, (
        f"the paginated walk must carry {multi_id}'s full interface set regardless of which page "
        f"it lands on; it reports {[n['NetworkInterfaceId'] for n in multi['NetworkInterfaces']]!r}"
    )

    net = ipaddress.ip_network(est["cidr"])
    ips = {}
    for iid, inst in seen.items():
        addrs = _every_private_ip(inst)
        expected = 3 if iid == multi_id else 1
        assert len(addrs) == expected, (
            f"instance {iid} should hold {expected} private IP(s) across its interfaces as seen "
            f"through the paginated walk; it holds {addrs!r}"
        )
        for addr in addrs:
            assert ipaddress.ip_address(addr) in net, (
                f"{iid} has private IP {addr!r}, outside the subnet CIDR {est['cidr']}"
            )
        ips[iid] = addrs
    all_ips = [a for addrs in ips.values() for a in addrs]
    assert len(set(all_ips)) == len(all_ips) == 8, (
        f"5 single-interface instances plus one two-interface instance must together hold 8 "
        f"distinct private IPs across the paginated walk; got {all_ips!r}"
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
    """Delete one network resource, retrying while a dependency drains; a real failure raises.

    A subnet holding a live ENI raises DependencyViolation and a VPC holding a subnet does the same,
    so a teardown that fires once loses the race against an instance that is still shutting down.
    """
    call = {"vpc": lambda: ec2.delete_vpc(VpcId=ident),
            "subnet": lambda: ec2.delete_subnet(SubnetId=ident),
            "sg": lambda: ec2.delete_security_group(GroupId=ident),
            "eni": lambda: ec2.delete_network_interface(NetworkInterfaceId=ident)}[kind]
    deadline = time.monotonic() + 150.0
    while True:
        try:
            call()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code:
                return
            if code != "DependencyViolation" or time.monotonic() > deadline:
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
        if time.monotonic() > deadline:
            raise AssertionError(f"{ids!r} did not reach terminated within 600s")
        time.sleep(5)

def _all_instances(ec2, filters=None) -> list[dict]:
    """Every instance in the region, PAGINATED.

    Other instances in the region can push a resource off page one, and a server-side filter
    narrows a page without bounding it.
    """
    assert ec2.can_paginate("describe_instances") is True, (
        f"describe_instances must be paginable before a walk means anything; can_paginate returned "
        f"{ec2.can_paginate('describe_instances')!r}"
    )
    out: list[dict] = []
    kwargs = {"Filters": filters} if filters else {}
    for page in ec2.get_paginator("describe_instances").paginate(**kwargs):
        for res in page["Reservations"]:
            out.extend(res["Instances"])
    return out

def _every_private_ip(instance: dict) -> list[str]:
    """Every private IPv4 the instance holds, across all of its interfaces."""
    return sorted({a["PrivateIpAddress"] for nic in instance["NetworkInterfaces"]
                   for a in nic["PrivateIpAddresses"]})

def _one(ec2, iid: str) -> dict:
    """The one instance with this ID; a bounded retry absorbs DescribeInstances' lag just after
    RunInstances returns the ID."""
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
    """Detach the interface if attached, wait for `available`, then delete it; a real failure raises.

    delete_network_interface on an attached interface fails InvalidParameterValue ("currently in
    use"), and a subnet holding the interface then fails DependencyViolation, so detach must
    complete before delete.
    """
    deadline = time.monotonic() + 300
    while True:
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
        elif eni["Status"] == "available":
            _delete_net(ec2, "eni", nic)
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"interface {nic} never reached available for delete")
        time.sleep(5)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
