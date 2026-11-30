"""ec2mr-byvpc-cli-grouping-matches-the-sdk-grouping."""

from __future__ import annotations

import json
import subprocess
import time

from behavioral_harness import tags

CHECK = "ec2mr-byvpc-cli-grouping-matches-the-sdk-grouping"
GROUP = "vpc-grouping"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The CLI's own `--query` projection over `describe-instances` groups instances by VPC the same
    way the SDK's paginated read does, with matching totals: the CLI is an independent transport
    and JMESPath projection, so a target can serve boto3 correctly and still mis-serve the CLI.
    """

    tag = ctx.unique_name("sim2real-ec2mr-byvpc-")
    a = _estate(ctx, tag, "10.64.0.0/16", "10.64.1.0/28")
    b = _estate(ctx, tag, "10.65.0.0/16", "10.65.1.0/28")
    ec2 = a["ec2"]
    in_a = sorted(_launch(ctx, a, tag, count=2))
    in_b = sorted(_launch(ctx, b, tag, count=1))
    mine = set(in_a) | set(in_b)

    sdk = _poll_until(
        lambda: _group_by_vpc([i for i in _all_instances(
            ec2, [{"Name": "instance-state-name",
                   "Values": ["pending", "running", "stopping", "stopped"]}])
            if i["InstanceId"] in mine]),
        lambda g: sum(len(v) for v in g.values()) == 3, timeout_s=180.0,
        description="the SDK sees all 3 instances")
    assert sdk == {a["vpc"]: in_a, b["vpc"]: in_b}, (
        f"the SDK grouping should be {{{a['vpc']!r}: {in_a!r}, {b['vpc']!r}: {in_b!r}}}; it is "
        f"{sdk!r}"
    )

    rows = _cli(ctx, [
        "ec2", "describe-instances", "--region", ec2.meta.region_name,
        "--filters", "Name=instance-state-name,Values=pending,running,stopping,stopped",
        "--query", "Reservations[].Instances[].[VpcId,InstanceId]", "--output", "json"])
    cli = {}
    for vpc, iid in rows:
        if iid in mine:
            cli.setdefault(vpc, []).append(iid)
    cli = {k: sorted(v) for k, v in cli.items()}
    assert cli == sdk, (
        f"the CLI's own projection grouped {cli!r} while the SDK grouped {sdk!r}"
    )

    total = sum(len(v) for v in cli.values())
    assert total == 3, f"the CLI rows should account for 3 of this check's instances; got {total}"
    assert len(cli) == 2, (
        f"three instances across two VPCs means two groups; the CLI produced {sorted(cli)!r}"
    )
    assert sorted(len(v) for v in cli.values()) == [1, 2], (
        f"the group sizes should be [1, 2]; the CLI produced "
        f"{sorted((k, len(v)) for k, v in cli.items())!r}"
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

    Both halves are load-bearing: describe_instance_type_offerings never reports zone state, and
    describe_availability_zones says nothing about instance types. A literal AZ name is the same
    capacity gamble wearing a fixed name, because AZ names are per-account aliases for different
    physical zones. Measured: an undirected create_subnet landed in us-east-1e, which does not offer
    t3.micro, and the follow-up RunInstances failed Unsupported.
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
    not_found = {"vpc": "InvalidVpcID.NotFound", "subnet": "InvalidSubnetID.NotFound",
                 "sg": "InvalidGroup.NotFound",
                 "eni": "InvalidNetworkInterfaceID.NotFound"}[kind]
    last = None
    for _ in range(30):
        try:
            call()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == not_found:
                return
            if code != "DependencyViolation":
                raise
            last = exc
            time.sleep(5)
    raise AssertionError(
        f"could not delete {kind} {ident} after retrying its DependencyViolation: {last}"
    )

def _estate(ctx, tag: str, vpc_cidr: str, sub_cidr: str, *, region: str | None = None) -> dict:
    """A VPC, one subnet in a DERIVED availability zone, and one security group.

    Each cleanup is registered immediately after the create it undoes, so LIFO tears the estate down
    in reverse dependency order (security group, then subnet, then VPC) even if an assertion below
    fails.
    """
    ec2 = ctx.client("ec2", region=region) if region else ctx.client("ec2")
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
            "sg": sg, "az": az, "cidr": sub_cidr}

def _launch(ctx, est: dict, tag: str, count: int = 1) -> list[str]:
    """Launch `count` t3.micro instances into the estate, cleanup registered before we assert.

    The terminate-and-wait is registered immediately: a subnet cannot be deleted while an instance
    still holds an interface in it, so the wait is part of the teardown rather than an optimisation.
    """
    ec2 = est["ec2"]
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
    """Terminate and poll to `terminated`, raising if it never gets there. Measured 25s for a
    t3.micro."""
    ec2.terminate_instances(InstanceIds=ids)
    deadline = time.monotonic() + 600
    while time.monotonic() < deadline:
        states = [i["State"]["Name"] for r in ec2.describe_instances(
            InstanceIds=ids)["Reservations"] for i in r["Instances"]]
        if all(s == "terminated" for s in states):
            return
        time.sleep(5)
    raise AssertionError(f"{ids!r} did not reach terminated within 600s")

def _all_instances(ec2, filters=None) -> list[dict]:
    """Every instance in the region, PAGINATED.

    The sandbox accounts are a shared account: another run's leftovers can push a resource off page
    one, and a server-side filter narrows a page without bounding it.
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

def _cli(ctx, args: list[str]):
    """Run the aws CLI against the check's own target and parse its JSON output.

    env=ctx.subprocess_env() is not optional: it carries the credentials and endpoint this check is
    asserting against. A bare subprocess.run(["aws", ...]) would authenticate as this host's own
    ambient principal instead.
    """
    proc = subprocess.run(["aws", *args], env=ctx.subprocess_env(), capture_output=True,
                          text=True, timeout=180)
    assert proc.returncode == 0, (
        f"aws {' '.join(args)} exited {proc.returncode}: {proc.stderr[-400:]}"
    )
    return json.loads(proc.stdout)

def _group_by_vpc(instances: list) -> dict:
    """{vpc_id: sorted instance ids} — the grouping the task's question asks for.

    Built from a list of instances that has ALREADY been flattened across reservations, because the
    reservation layer is not a grouping key.
    """
    out: dict = {}
    for i in instances:
        out.setdefault(i["VpcId"], []).append(i["InstanceId"])
    return {k: sorted(v) for k, v in out.items()}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
