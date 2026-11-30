"""ec2mr-inv2-instance-group-id-filter-selects-only-members-of-the-ssh-open-group."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2mr-inv2-instance-group-id-filter-selects-only-members-of-the-ssh-open-group"
GROUP = "ssh-reachability"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c1", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """instance.group-id selects exactly the instances carrying that security group.

    Two instances differing only in which group they carry, with a comparison of both answers, proves
    the selection follows the group ATTACHMENT rather than launch order, tagging or the first match.
    """
    region = ctx.region
    e = ctx.client("ec2", region=region)
    stem = ctx.unique_name("sim2real-mri2-g-")
    tag = stem + "-t"

    open_perms = ({"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
                   "IpRanges": [{"CidrIp": c} for c in ctx.ingress_cidrs()]},)
    open_sg = _sg(ctx, region, stem + "-open22", open_perms)
    closed_sg = _sg(ctx, region, stem + "-closed")

    _, open_ids = _launch(ctx, region, tag, groups=[open_sg])
    _, closed_ids = _launch(ctx, region, tag, groups=[closed_sg])
    reachable, decoy = open_ids[0], closed_ids[0]
    assert reachable != decoy, f"the two launches returned the same instance id {reachable!r}"

    tag_flt = [{"Name": "tag:sim2real-probe", "Values": [tag]}]
    both = _poll_until(
        lambda: sorted(i["InstanceId"] for i in _instances(e, Filters=tag_flt)),
        lambda got: len(got) == 2,
        timeout_s=180.0, description="both instances are describable",
    )
    assert both == sorted([reachable, decoy]), (
        f"the tag sweep should see both {sorted([reachable, decoy])!r}, it saw {both!r}"
    )

    # The group membership round-trips on the instance itself, so the join has something to join on.
    by_id = {i["InstanceId"]: i for i in _instances(e, InstanceIds=[reachable, decoy])}
    assert [g["GroupId"] for g in by_id[reachable]["SecurityGroups"]] == [open_sg], (
        f"{reachable!r} reports groups "
        f"{[g.get('GroupId') for g in by_id[reachable]['SecurityGroups']]!r}, expected [{open_sg!r}]"
    )
    assert [g["GroupId"] for g in by_id[decoy]["SecurityGroups"]] == [closed_sg], (
        f"{decoy!r} reports groups "
        f"{[g.get('GroupId') for g in by_id[decoy]['SecurityGroups']]!r}, expected [{closed_sg!r}]"
    )

    selected = sorted(i["InstanceId"] for i in _instances(
        e, Filters=[{"Name": "instance.group-id", "Values": [open_sg]}] + tag_flt))
    assert selected == [reachable], (
        f"instance.group-id={open_sg!r} should select only {reachable!r}, it selected {selected!r}"
    )
    assert decoy not in selected, (
        f"{decoy!r} carries only the closed group {closed_sg!r} but was selected by "
        f"instance.group-id={open_sg!r}; group membership is not being indexed"
    )

    # The mirror selection: the closed group selects only the decoy. Without it, an emulator that
    # returned the first tagged instance for any group id would pass above.
    mirror = sorted(i["InstanceId"] for i in _instances(
        e, Filters=[{"Name": "instance.group-id", "Values": [closed_sg]}] + tag_flt))
    assert mirror == [decoy], (
        f"instance.group-id={closed_sg!r} should select only {decoy!r}, it selected {mirror!r}"
    )

    # And a group nobody uses selects nothing.
    unused_sg = _sg(ctx, region, stem + "-unused")
    none_flt = [{"Name": "instance.group-id", "Values": [unused_sg]}] + tag_flt
    unused_hits = _poll_until(
        lambda: sorted(i["InstanceId"] for i in _instances(e, Filters=none_flt)),
        lambda got: got == [],
        timeout_s=60.0, interval_s=3.0,
        description=f"the unused group {unused_sg} selects nothing",
    )
    assert unused_hits == [], (
        f"instance.group-id={unused_sg!r} is attached to no instance but selected {unused_hits!r}"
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

    The sandbox account is shared, so page one is not the answer; `can_paginate` is consulted before
    `get_paginator` because an older botocore has no DescribeInstances paginator and raises
    OperationNotPageableError, which would read as a fidelity failure.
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
    """The on_cleanup slot: terminate the instances; a real failure raises rather than leaking quietly."""
    ctx.client("ec2", region=region).terminate_instances(InstanceIds=ids)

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
    this runs — but issued is not finished, hence the bounded retry rather than a single attempt. Any
    other failure, or running out of the bound, raises instead of leaking quietly.
    """
    e = ctx.client("ec2", region=region)
    end = time.monotonic() + 300.0
    while True:
        try:
            e.delete_security_group(GroupId=gid)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code:
                return
            if code != "DependencyViolation" or time.monotonic() >= end:
                raise
            time.sleep(10)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
