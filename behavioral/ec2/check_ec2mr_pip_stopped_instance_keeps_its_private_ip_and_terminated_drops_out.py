"""ec2mr-pip-stopped-instance-keeps-its-private-ip-and-terminated-drops-out."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ec2mr-pip-stopped-instance-keeps-its-private-ip-and-terminated-drops-out"
GROUP = "private-ip-inventory"
SERVICES = ["ec2"]

# A stop takes about a minute and a terminate a little longer; this deadline bounds each wait.
_STATE_DEADLINE_S = 600.0


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """A stopped instance keeps its private IP and its interface; a terminated one loses both.

    A state-filtered enumeration (pending,running,stopping,stopped) keeps a stopped instance with
    its address but drops a terminated one, which stays visible to an unfiltered enumeration.
    """

    tag = ctx.unique_name("sim2real-ec2mr-pip-")
    est = _estate(ctx, tag, "10.61.0.0/16", "10.61.1.0/28")
    ec2 = ctx.client("ec2")
    keep, gone = _launch(ctx, est, tag, count=2)
    states = ["pending", "running", "stopping", "stopped"]

    def filtered_ids():
        return {i["InstanceId"] for i in _all_instances(
            ec2, [{"Name": "vpc-id", "Values": [est["vpc"]]},
                  {"Name": "instance-state-name", "Values": states}])}

    _poll_until(lambda: [_one(ec2, i)["State"]["Name"] for i in (keep, gone)],
                lambda ss: all(s == "running" for s in ss),
                timeout_s=_STATE_DEADLINE_S, description="both instances reach running")
    ip_before = _one(ec2, gone)["PrivateIpAddress"]
    assert filtered_ids() == {keep, gone}, (
        f"both running instances belong in the state-filtered enumeration; it holds "
        f"{sorted(filtered_ids())!r}, expected {sorted([keep, gone])!r}"
    )

    ec2.stop_instances(InstanceIds=[gone])
    stopped = _poll_until(lambda: _one(ec2, gone), lambda i: i["State"]["Name"] == "stopped",
                          timeout_s=_STATE_DEADLINE_S, interval_s=5.0,
                          description=f"{gone} reaches stopped")
    assert stopped.get("PrivateIpAddress") == ip_before, (
        f"a stopped instance keeps its private IP: {gone} had {ip_before!r} and now reports "
        f"{stopped.get('PrivateIpAddress')!r}"
    )
    assert len(stopped["NetworkInterfaces"]) == 1, (
        f"a stopped instance keeps its network interface; {gone} reports "
        f"{len(stopped['NetworkInterfaces'])} of them"
    )
    assert _every_private_ip(stopped) == [ip_before], (
        f"the stopped instance's address set should still be [{ip_before!r}]; it is "
        f"{_every_private_ip(stopped)!r}"
    )
    assert gone in filtered_ids(), (
        f"'stopped' is one of the four states the answer includes, so {gone} must still be in the "
        f"filtered enumeration {sorted(filtered_ids())!r}"
    )

    ec2.terminate_instances(InstanceIds=[gone])
    dead = _poll_until(lambda: _one(ec2, gone), lambda i: i["State"]["Name"] == "terminated",
                       timeout_s=_STATE_DEADLINE_S, interval_s=5.0,
                       description=f"{gone} reaches terminated")
    assert "PrivateIpAddress" not in dead, (
        f"a terminated instance no longer reports a private address; {gone} still reports "
        f"{dead.get('PrivateIpAddress')!r}"
    )
    assert dead["NetworkInterfaces"] == [], (
        f"a terminated instance releases its interfaces; {gone} reports "
        f"{[n['NetworkInterfaceId'] for n in dead['NetworkInterfaces']]!r}"
    )
    after = filtered_ids()
    assert gone not in after, (
        f"a terminated instance must not appear in the state-filtered enumeration; it holds "
        f"{sorted(after)!r}"
    )
    assert keep in after, (
        f"the untouched instance {keep} must still be in the filtered enumeration {sorted(after)!r}"
        f" — otherwise the filter dropped everything and the assertion above is vacuous"
    )
    # The differential barrier for the absence above: the instance is still enumerable, so its
    # disappearance from the filtered set is the FILTER's doing and not the instance's.
    unfiltered = {i["InstanceId"] for i in _all_instances(ec2)}
    assert gone in unfiltered, (
        f"a terminated instance stays visible to an enumeration with NO state filter for a while; "
        f"{gone} is absent from a {len(unfiltered)}-instance unfiltered enumeration, so the state "
        f"filter above proved nothing"
    )
    # The reason the enumeration above cannot be vpc-scoped: a terminated instance has released
    # its interfaces, so it does not answer a vpc-id filter either. Two independent
    # reasons it leaves the answer, and an emulator that models only the state filter fails this one.
    vpc_scoped = {i["InstanceId"] for i in _all_instances(
        ec2, [{"Name": "vpc-id", "Values": [est["vpc"]]}])}
    assert gone not in vpc_scoped, (
        f"{gone} is terminated and holds no interface, so a vpc-id filter on {est['vpc']} cannot "
        f"match it; the filtered enumeration returned {sorted(vpc_scoped)!r}"
    )
    assert keep in vpc_scoped, (
        f"the untouched instance {keep} must still answer the vpc-id filter on {est['vpc']}; it "
        f"returned {sorted(vpc_scoped)!r}, so the absence above proves nothing"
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
    """Terminate and poll to `terminated`; raises if it does not converge."""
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
