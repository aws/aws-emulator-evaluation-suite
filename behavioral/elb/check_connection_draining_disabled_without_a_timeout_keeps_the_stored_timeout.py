"""connection-draining-disabled-without-a-timeout-keeps-the-stored-timeout."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "connection-draining-disabled-without-a-timeout-keeps-the-stored-timeout"
GROUP = "attributes"
SERVICES = ["elb"]

# A deleted Classic Load Balancer releases its network interfaces some minutes later, and the
# subnet and security group cannot be deleted until they are gone.
_ENI_RELEASE_WAIT_S = 600.0


def _error(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _when_elb_enis_released(ec2, vpc_id: str, delete):
    """Wait until no load-balancer interface remains in ``vpc_id``, then run ``delete``."""

    def run() -> None:
        deadline = time.monotonic() + _ENI_RELEASE_WAIT_S
        while True:
            enis = ec2.describe_network_interfaces(
                Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["NetworkInterfaces"]
            held = [e["NetworkInterfaceId"] for e in enis
                    if e.get("Description", "").startswith("ELB ")]
            if not held:
                break
            if time.monotonic() > deadline:
                raise AssertionError(f"{len(held)} load balancer interface(s) still in the VPC")
            time.sleep(2)
        for attempt in range(8):
            try:
                delete()
                return
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == 7:
                    raise
            time.sleep(min(2 ** attempt, 20))

    return run


def _private_network(ctx, ec2) -> tuple[str, str, str]:
    """A tagged VPC with one subnet in an available zone and an empty security group."""
    tag = [{"Key": "sim2real", "Value": CHECK}]
    vpc_id = ec2.create_vpc(
        CidrBlock="10.73.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))

    zones = sorted(
        z["ZoneName"] for z in ec2.describe_availability_zones(Filters=[
            {"Name": "state", "Values": ["available"]},
            {"Name": "zone-type", "Values": ["availability-zone"]},
        ])["AvailabilityZones"])
    assert zones, f"no available zone in {ctx.region}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.73.1.0/24", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_when_elb_enis_released(ec2, vpc_id, _teardown(
        lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound")))

    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-clb-sg-"), Description="sim2real classic lb",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tag}])["GroupId"]
    ctx.on_cleanup(_when_elb_enis_released(ec2, vpc_id, _teardown(
        lambda: ec2.delete_security_group(GroupId=sg_id), "InvalidGroup.NotFound")))
    return vpc_id, subnet_id, sg_id


def _internal_clb(ctx, elb, subnet_id: str, sg_id: str) -> str:
    """An internal Classic Load Balancer with one HTTP listener; its name."""
    name = ctx.unique_name("sim2real-clb-")
    elb.create_load_balancer(
        LoadBalancerName=name, Scheme="internal", Subnets=[subnet_id], SecurityGroups=[sg_id],
        Listeners=[{"Protocol": "HTTP", "LoadBalancerPort": 80,
                    "InstanceProtocol": "HTTP", "InstancePort": 80}],
        Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda n=name: elb.delete_load_balancer(LoadBalancerName=n))
    return name


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """ModifyLoadBalancerAttributes answers with only the ConnectionDraining it set; disabling it
    without a Timeout reports 300 yet keeps the stored timeout, which a re-enable picks up again.
    """
    ec2 = ctx.client("ec2")
    elb = ctx.client("elb")
    _vpc_id, subnet_id, sg_id = _private_network(ctx, ec2)
    lb_name = _internal_clb(ctx, elb, subnet_id, sg_id)

    def draining() -> dict:
        attributes = elb.describe_load_balancer_attributes(LoadBalancerName=lb_name)
        return attributes["LoadBalancerAttributes"]["ConnectionDraining"]

    initial = draining()
    assert initial == {"Enabled": False, "Timeout": 300}, (
        f"a new load balancer reports ConnectionDraining {initial!r}")

    enabled = elb.modify_load_balancer_attributes(
        LoadBalancerName=lb_name,
        LoadBalancerAttributes={"ConnectionDraining": {"Enabled": True, "Timeout": 45}})
    assert enabled["LoadBalancerName"] == lb_name, (
        f"the response names load balancer {enabled['LoadBalancerName']!r}")
    assert enabled["LoadBalancerAttributes"] == {
        "ConnectionDraining": {"Enabled": True, "Timeout": 45}}, (
        f"enabling with Timeout 45 answered {enabled['LoadBalancerAttributes']!r}")

    disabled = elb.modify_load_balancer_attributes(
        LoadBalancerName=lb_name, LoadBalancerAttributes={"ConnectionDraining": {"Enabled": False}})
    assert disabled["LoadBalancerAttributes"] == {
        "ConnectionDraining": {"Enabled": False, "Timeout": 300}}, (
        f"disabling without a Timeout answered {disabled['LoadBalancerAttributes']!r}")
    stored = draining()
    assert stored == {"Enabled": False, "Timeout": 45}, (
        f"after disabling without a Timeout the load balancer reports {stored!r}")

    got = _error(lambda: elb.modify_load_balancer_attributes(
        LoadBalancerName=lb_name,
        LoadBalancerAttributes={"ConnectionDraining": {"Enabled": True, "Timeout": 3601}}))
    assert got == ("ValidationError",
                   "Time out must be at least 1 second and no more than 3600 seconds"), (
        f"a draining Timeout of 3601 answered {got!r}")
    after_refusal = draining()
    assert after_refusal == {"Enabled": False, "Timeout": 45}, (
        f"the refused Timeout 3601 left ConnectionDraining at {after_refusal!r}")

    reenabled = elb.modify_load_balancer_attributes(
        LoadBalancerName=lb_name, LoadBalancerAttributes={"ConnectionDraining": {"Enabled": True}})
    assert reenabled["LoadBalancerAttributes"] == {
        "ConnectionDraining": {"Enabled": True, "Timeout": 45}}, (
        f"re-enabling without a Timeout answered {reenabled['LoadBalancerAttributes']!r}")
    final = draining()
    assert final == {"Enabled": True, "Timeout": 45}, (
        f"after re-enabling the load balancer reports {final!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
