"""ec2mr-inv2-stopping-an-instance-releases-its-public-ip-and-drops-it-from-the-running-filter."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2mr-inv2-stopping-an-instance-releases-its-public-ip-and-drops-it-from-the-running-filter"
GROUP = "ssh-reachability"
SERVICES = ["ec2"]

# A documentation range (RFC 5737), not 0.0.0.0/0: the check asserts DescribeSecurityGroups' filter
# matching, never dials the port, so a real world-open rule would add exposure for no assertion.
_SSH_OPEN = ({"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
              "IpRanges": [{"CidrIp": "198.51.100.0/24"}]},)
# The filter triple that derives SSH-reachability: open port 22 both ways plus the matching CIDR.
_SSH_FILTERS = [{"Name": "ip-permission.from-port", "Values": ["22"]},
                {"Name": "ip-permission.to-port", "Values": ["22"]},
                {"Name": "ip-permission.cidr", "Values": ["198.51.100.0/24"]}]



@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stop drops the mapped public IPv4 (present to ABSENT, never nulled) and the NIC's
    Association, while the private address is unchanged, so the instance falls out of both the
    running-state filter and the full SSH-reachability filter derivation it feeds.
    """
    region = ctx.region
    e = ctx.client("ec2", region=region)
    stem = ctx.unique_name("sim2real-mri2-s-")
    tag = stem + "-t"

    open_sg = _sg(ctx, region, stem + "-open22", _SSH_OPEN)
    _, ids = _launch(ctx, region, tag, groups=[open_sg])
    iid = ids[0]

    # `running` is required before a stop is even legal, and the public IP is what we are about to see
    # released, so poll for both together in one predicate.
    live = _poll_until(
        lambda: (_settling(e, InstanceIds=[iid]) or [{}])[0],
        lambda i: i.get("State", {}).get("Name") == "running" and "PublicIpAddress" in i,
        timeout_s=300.0,
        description=f"{iid} is running with a public IPv4",
    )
    public_ip = live["PublicIpAddress"]
    private_ip = live["PrivateIpAddress"]
    assert public_ip and private_ip, (
        f"{iid!r} reports public {public_ip!r} and private {private_ip!r}"
    )

    running_flt = [{"Name": "tag:sim2real-probe", "Values": [tag]},
                   {"Name": "instance-state-name", "Values": ["running"]}]
    before = sorted(i["InstanceId"] for i in _instances(e, Filters=running_flt))
    assert before == [iid], (
        f"the running filter should see {iid!r} before the stop, it saw {before!r}"
    )
    reach_before = sorted(i["InstanceId"] for i in _instances(e, Filters=running_flt + [
        {"Name": "instance.group-id", "Values": [open_sg]}]) if "PublicIpAddress" in i)
    assert reach_before == [iid], (
        f"the full SSH-reachability derivation should yield {iid!r} before the stop, it yielded "
        f"{reach_before!r}"
    )

    e.stop_instances(InstanceIds=[iid])
    stopped = _poll_until(
        lambda: _instances(e, InstanceIds=[iid])[0],
        lambda i: i["State"]["Name"] == "stopped",
        timeout_s=300.0, interval_s=5.0,
        description=f"{iid} reaches stopped",
    )

    assert "PublicIpAddress" not in stopped, (
        f"{iid!r} still reports PublicIpAddress {stopped.get('PublicIpAddress')!r} after reaching "
        f"stopped. A mapped public IPv4 is released on stop — only an Elastic IP survives, and this "
        f"instance has none — so the key must be ABSENT, not retained and not nulled"
    )
    assert stopped["PrivateIpAddress"] == private_ip, (
        f"{iid!r} reported private address {private_ip!r} while running and "
        f"{stopped.get('PrivateIpAddress')!r} while stopped; the private address survives a stop"
    )
    nic = stopped["NetworkInterfaces"][0]
    assert "Association" not in nic, (
        f"{iid!r} is stopped but its network interface still reports an Association: "
        f"{nic.get('Association')!r}"
    )

    # Differential barrier: the instance did not disappear, it changed state. Without this, the two
    # absences above are satisfied by an emulator that simply forgot the instance.
    still = _instances(e, Filters=[{"Name": "tag:sim2real-probe", "Values": [tag]}])
    assert [i["InstanceId"] for i in still] == [iid], (
        f"the unfiltered tag sweep should still return {iid!r}, it returned "
        f"{[i['InstanceId'] for i in still]!r}"
    )
    assert still[0]["State"]["Name"] == "stopped", (
        f"{iid!r} reads as {still[0]['State']['Name']!r} in the unfiltered sweep, expected 'stopped'"
    )

    after = sorted(i["InstanceId"] for i in _instances(e, Filters=running_flt))
    assert after == [], (
        f"the running filter still returns {after!r} for a stopped instance"
    )
    reach_after = sorted(i["InstanceId"] for i in _instances(e, Filters=running_flt + [
        {"Name": "instance.group-id", "Values": [open_sg]}]) if "PublicIpAddress" in i)
    assert reach_after == [], (
        f"the SSH-reachability derivation still yields {reach_after!r} after the instance stopped and "
        f"lost its public address"
    )

    # The group is untouched by all of this: the exclusion came from the instance, not from the rule.
    assert open_sg in {g["GroupId"] for g in e.describe_security_groups(
        Filters=_SSH_FILTERS)["SecurityGroups"]}, (
        f"the open group {open_sg!r} stopped matching the SSH filter triple across the stop"
    )

# ===== helpers =====
def _poll_until(probe, predicate, *, timeout_s, interval_s=4.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")

def _instances(e, **kw) -> list[dict]:
    """Every instance matching kw, flattened out of Reservations, paginated.

    The account is shared with concurrent runs, so page one is not the whole answer;
    `can_paginate` is consulted before `get_paginator` because an older botocore has no
    DescribeInstances paginator and raises OperationNotPageableError, which would read as a
    fidelity failure.
    """
    out: list[dict] = []
    if e.can_paginate("describe_instances"):
        for page in e.get_paginator("describe_instances").paginate(**kw):
            out.extend(i for r in page["Reservations"] for i in r["Instances"])
        return out
    token = None
    while True:
        resp = e.describe_instances(**({**kw, "NextToken": token} if token else kw))
        out.extend(i for r in resp["Reservations"] for i in r["Instances"])
        token = resp.get("NextToken")
        if not token:
            return out

def _settling(e, **kw) -> list[dict]:
    """``_instances`` while a JUST-LAUNCHED id may not have propagated yet.

    MEASURED: DescribeInstances by InstanceIds raises InvalidInstanceID.NotFound for seconds after
    RunInstances returned the id, so a visibility poll whose probe calls _instances directly dies on
    the propagation window instead of waiting it out. Only the propagation code is absorbed, only
    while polling for the instance to APPEAR, and the caller's predicate still has to be met before
    the deadline — so a target that never shows the instance still fails.
    """
    try:
        return _instances(e, **kw)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return []
        raise

def _ami(e) -> str:
    """The newest Amazon-owned AL2023 minimal x86_64 AMI in this client's region.

    Derived, never hardcoded: an AMI id is region-scoped and rotates, so a literal is both wrong in
    two of the three regions and stale within weeks.
    """
    imgs = e.describe_images(Owners=["amazon"], Filters=[
        {"Name": "name", "Values": ["al2023-ami-minimal-*-x86_64"]},
        {"Name": "state", "Values": ["available"]}])["Images"]
    assert imgs, "no available Amazon-owned al2023 minimal x86_64 AMI in this region"
    return max(imgs, key=lambda i: i["CreationDate"])["ImageId"]

def _launch_subnet(ctx, region, e, want="t3.micro") -> str:
    """A shared-network subnet in an availability zone that actually OFFERS `want`.

    Both catalogues are load-bearing and neither alone is sufficient:
    describe_instance_type_offerings does not report zone STATE, and describe_availability_zones says
    nothing about instance types. Never hardcode a zone name — zone names are per-account aliases for
    different physical zones. Measured: an unqualified subnet landed in us-east-1e, which does not
    offer t3.micro, and the follow-up RunInstances failed Unsupported.

    The run's shared network is used deliberately: the VPC-per-region quota is unraised in the
    pool, and a carved check that creates its own VPC per region would consume it for no assertion.
    """
    offered = {o["Location"] for o in e.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [want]}])["InstanceTypeOfferings"]}
    usable = {z["ZoneName"] for z in e.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered}
    assert usable, f"no available AZ offers {want!r}; offerings were {sorted(offered)!r}"
    subnets = ctx.network(region).subnets
    subs = sorted(subnets[az] for az in usable if az in subnets)
    assert subs, (
        f"no shared-network subnet in an AZ offering {want!r}; usable AZs were {sorted(usable)!r}, "
        f"the network spans {sorted(subnets)!r}"
    )
    return subs[0]

def _launch(ctx, region, tag, *, count=1, groups=None, public=True):
    """Launch `count` t3.micro instances in `region`, tagged, with teardown registered immediately.

    Returns (run_instances response, instance ids). EC2 resources are tagged AT CREATION because an
    untagged leak bills and no tag-based cleanup can find it.
    """
    e = ctx.client("ec2", region=region)
    subnet = _launch_subnet(ctx, region, e)
    kw = {
        "ImageId": _ami(e),
        "InstanceType": "t3.micro",
        "MinCount": count,
        "MaxCount": count,
        "TagSpecifications": [{"ResourceType": "instance", "Tags": [
            {"Key": "sim2real-probe", "Value": tag}, {"Key": "Name", "Value": tag}]}],
    }
    if public:
        kw["SubnetId"] = subnet
        if groups:
            kw["SecurityGroupIds"] = list(groups)
    else:
        # A shared-network subnet maps a public IP on launch, so suppressing it requires the
        # NetworkInterfaces form; SubnetId and SecurityGroupIds may not be repeated alongside it.
        nic = {"DeviceIndex": 0, "SubnetId": subnet, "AssociatePublicIpAddress": False}
        if groups:
            nic["Groups"] = list(groups)
        kw["NetworkInterfaces"] = [nic]
    resp = e.run_instances(**kw)
    ids = [i["InstanceId"] for i in resp["Instances"]]
    ctx.on_cleanup(lambda: _terminate_net(ctx, region, ids))
    return resp, ids

def _terminate_net(ctx, region: str, ids: list[str]) -> None:
    """The on_cleanup slot: terminate, returning only on a dead id and raising every other failure."""
    try:
        ctx.client("ec2", region=region).terminate_instances(InstanceIds=ids)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise

def _sg(ctx, region: str, name: str, perms=()):
    """A security group in `region`'s shared network, with teardown registered before any ingress.

    Registered before the authorize so that a failing assertion between the two still deletes it.
    """
    e = ctx.client("ec2", region=region)
    gid = e.create_security_group(
        GroupName=name, Description=f"sim2real scenario probe {name}", VpcId=ctx.network(region).vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real-probe", "Value": name}]}])["GroupId"]
    ctx.on_cleanup(lambda: _delete_sg_net(ctx, region, gid))
    if perms:
        e.authorize_security_group_ingress(GroupId=gid, IpPermissions=list(perms))
    return gid

def _delete_sg_net(ctx, region: str, gid: str) -> None:
    """The on_cleanup slot for a security group: retry DependencyViolation, else raise.

    terminate_instances returns long before the instance's ENI is released, and a group still attached
    to an ENI fails DeleteSecurityGroup with DependencyViolation. Cleanup is LIFO and the group is
    registered before the instances that use it, so the terminate has already been issued by the time
    this runs — but issued is not finished, hence the bounded retry rather than a single attempt.
    """
    e = ctx.client("ec2", region=region)
    end = time.monotonic() + 300.0
    while True:
        try:
            e.delete_security_group(GroupId=gid)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code == "DependencyViolation" and time.monotonic() < end:
                time.sleep(10)
                continue
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
