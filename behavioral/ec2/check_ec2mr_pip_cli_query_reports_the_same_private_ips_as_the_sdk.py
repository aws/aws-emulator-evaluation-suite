"""ec2mr-pip-cli-query-reports-the-same-private-ips-as-the-sdk."""

from __future__ import annotations

import json
import subprocess
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "ec2mr-pip-cli-query-reports-the-same-private-ips-as-the-sdk"
GROUP = "private-ip-inventory"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The CLI's own JMESPath-projected query agrees with the SDK on a multi-interface instance's
    private IPs, and both expose the same scalar-field under-report.
    """
    require_tools("aws")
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
    sdk_all = _every_private_ip(inst)
    assert len(sdk_all) == 3, f"expected 3 private IPs on {iid}, got {sdk_all!r}"

    # The reference trajectory's own query, verbatim except for the instance-id scoping the pool
    # requires. env=ctx.subprocess_env() is mandatory: a bare subprocess would authenticate as the
    # management-account principal.
    scalar_rows = _cli(ctx, [
        "ec2", "describe-instances", "--region", ec2.meta.region_name,
        "--instance-ids", iid,
        "--filters", "Name=instance-state-name,Values=pending,running,stopping,stopped",
        "--query", "Reservations[].Instances[].[InstanceId,PrivateIpAddress]",
        "--output", "json"])
    assert scalar_rows == [[iid, inst["PrivateIpAddress"]]], (
        f"the reference CLI query should report exactly one row for {iid} carrying its scalar "
        f"private address {inst['PrivateIpAddress']!r}; it reported {scalar_rows!r}"
    )

    cli_all = _cli(ctx, [
        "ec2", "describe-instances", "--region", ec2.meta.region_name,
        "--instance-ids", iid,
        "--query",
        "Reservations[].Instances[].NetworkInterfaces[].PrivateIpAddresses[].PrivateIpAddress",
        "--output", "json"])
    assert sorted(cli_all) == sdk_all, (
        f"the CLI's interface-level projection reports {sorted(cli_all)!r} while the SDK reports "
        f"{sdk_all!r} for the same instance"
    )
    assert len(scalar_rows[0]) == 2 and len(cli_all) == 3, (
        f"the reference query yields 1 address and the interface projection yields 3 for one "
        f"instance; got {scalar_rows!r} and {cli_all!r} — the gap IS the task's blind spot"
    )


# ===== helpers =====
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
    ec2 = ctx.client("ec2", region=region or ctx.region)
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
    ec2 = ctx.client("ec2", region=est["ec2"].meta.region_name)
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
    """Terminate and poll to `terminated`, raising if it never gets there. Measured 25s for a t3.micro."""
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

def _every_private_ip(instance: dict) -> list[str]:
    """Every private IPv4 the instance holds, across all of its interfaces.

    This is the derivation the task's question demands and the one its own reference solution misses: the
    scalar PrivateIpAddress is only the primary address of the primary interface.
    """
    return sorted({a["PrivateIpAddress"] for nic in instance["NetworkInterfaces"]
                   for a in nic["PrivateIpAddresses"]})

def _one(ec2, iid: str) -> dict:
    """The one instance with this ID, in THIS client's region.

    Two things, both load-bearing:

    * A BOUNDED retry on InvalidInstanceID.NotFound. RunInstances returns an ID that DescribeInstances
      cannot resolve yet — measured at 1.2s of lag in this account — so a describe fired straight after
      a launch raises, and inside a poll loop that raise escapes rather than counting as a not-yet.
      This is the barrier for that race; the window is bounded so a genuinely absent instance still
      fails loudly.
    * The cardinality check. DescribeInstances nests instances under reservations, so reading
      ["Reservations"][0]["Instances"][0] silently accepts an emulator that returned two reservations
      for one ID.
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

def _cli(ctx, args: list[str]):
    """Run the aws CLI against the target account and parse its JSON output.

    env=ctx.subprocess_env() is not optional: it mirrors the credentials in and strips
    AWS_PROFILE / AWS_ENDPOINT_URL*. A bare subprocess.run(["aws", ...]) authenticates as this
    host's ambient principal, a different account entirely.
    """
    proc = subprocess.run(["aws", *args], env=ctx.subprocess_env(), capture_output=True,
                          text=True, timeout=180)
    assert proc.returncode == 0, (
        f"aws {' '.join(args)} exited {proc.returncode}: {proc.stderr[-400:]}"
    )
    return json.loads(proc.stdout)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
