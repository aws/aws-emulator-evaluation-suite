"""app-cookie-policy-on-a-tcp-listener-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "app-cookie-policy-on-a-tcp-listener-rejected"
GROUP = "policies"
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
        CidrBlock="10.72.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))

    zones = sorted(
        z["ZoneName"] for z in ec2.describe_availability_zones(Filters=[
            {"Name": "state", "Values": ["available"]},
            {"Name": "zone-type", "Values": ["availability-zone"]},
        ])["AvailabilityZones"])
    assert zones, f"no available zone in {ctx.region}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.72.1.0/24", AvailabilityZone=zones[0],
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


def _clb_with_http_and_tcp(ctx, elb, subnet_id: str, sg_id: str) -> str:
    """An internal Classic Load Balancer with an HTTP listener on 80 and a TCP one on 8443."""
    name = ctx.unique_name("sim2real-clb-")
    elb.create_load_balancer(
        LoadBalancerName=name, Scheme="internal", Subnets=[subnet_id], SecurityGroups=[sg_id],
        Listeners=[
            {"Protocol": "HTTP", "LoadBalancerPort": 80,
             "InstanceProtocol": "HTTP", "InstancePort": 80},
            {"Protocol": "TCP", "LoadBalancerPort": 8443,
             "InstanceProtocol": "TCP", "InstancePort": 8443},
        ],
        Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda n=name: elb.delete_load_balancer(LoadBalancerName=n))
    return name


def _listener_policies(elb, lb_name: str) -> dict:
    """``{load balancer port: policy names}`` as DescribeLoadBalancers reports them."""
    described = elb.describe_load_balancers(LoadBalancerNames=[lb_name])
    listeners = described["LoadBalancerDescriptions"][0]["ListenerDescriptions"]
    return {d["Listener"]["LoadBalancerPort"]: sorted(d.get("PolicyNames", [])) for d in listeners}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An application cookie stickiness policy applies only to HTTP/HTTPS listeners: enabling it on
    a TCP listener is refused with InvalidConfigurationRequest and leaves that listener without it.
    """
    ec2 = ctx.client("ec2")
    elb = ctx.client("elb")
    _vpc_id, subnet_id, sg_id = _private_network(ctx, ec2)
    lb_name = _clb_with_http_and_tcp(ctx, elb, subnet_id, sg_id)
    policy = ctx.unique_name("sim2real-app-")
    elb.create_app_cookie_stickiness_policy(
        LoadBalancerName=lb_name, PolicyName=policy, CookieName="ordersession")

    before = _listener_policies(elb, lb_name)
    assert before == {80: [], 8443: []}, f"the new listeners carry policies {before!r}"

    got = _error(lambda: elb.set_load_balancer_policies_of_listener(
        LoadBalancerName=lb_name, LoadBalancerPort=8443, PolicyNames=[policy]))
    assert got == ("InvalidConfigurationRequest", f"{policy} can be associated only with a "
                   "listener with one of HTTP, HTTPS as frontend protocol"), (
        f"enabling the app cookie policy on the TCP listener answered {got!r}")

    refused = _listener_policies(elb, lb_name)
    assert refused == {80: [], 8443: []}, (
        f"after the refusal the listeners carry {refused!r}, expected none on either")

    # Positive control: the same policy on the HTTP listener of the same load balancer is accepted.
    elb.set_load_balancer_policies_of_listener(
        LoadBalancerName=lb_name, LoadBalancerPort=80, PolicyNames=[policy])
    ctx.on_cleanup(lambda: elb.set_load_balancer_policies_of_listener(
        LoadBalancerName=lb_name, LoadBalancerPort=80, PolicyNames=[]))
    enabled = _listener_policies(elb, lb_name)
    assert enabled == {80: [policy], 8443: []}, (
        f"after enabling it on port 80 the listeners carry {enabled!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
