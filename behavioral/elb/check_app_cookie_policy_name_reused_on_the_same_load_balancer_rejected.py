"""app-cookie-policy-name-reused-on-the-same-load-balancer-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "app-cookie-policy-name-reused-on-the-same-load-balancer-rejected"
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
        CidrBlock="10.71.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))

    zones = sorted(
        z["ZoneName"] for z in ec2.describe_availability_zones(Filters=[
            {"Name": "state", "Values": ["available"]},
            {"Name": "zone-type", "Values": ["availability-zone"]},
        ])["AvailabilityZones"])
    assert zones, f"no available zone in {ctx.region}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.71.1.0/24", AvailabilityZone=zones[0],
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


def _app_cookie_policies(elb, lb_name: str) -> list:
    described = elb.describe_load_balancers(LoadBalancerNames=[lb_name])
    return described["LoadBalancerDescriptions"][0]["Policies"]["AppCookieStickinessPolicies"]


def _cookie_attribute(elb, lb_name: str, policy: str) -> list:
    found = elb.describe_load_balancer_policies(
        LoadBalancerName=lb_name, PolicyNames=[policy])["PolicyDescriptions"]
    return [(p["PolicyName"], p["PolicyTypeName"],
             [(a["AttributeName"], a["AttributeValue"]) for a in p["PolicyAttributeDescriptions"]])
            for p in found]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An app cookie policy name is unique per load balancer: reusing it on the same one is refused
    with DuplicatePolicyName and keeps the first cookie, while another load balancer may take it.
    """
    ec2 = ctx.client("ec2")
    elb = ctx.client("elb")
    _vpc_id, subnet_id, sg_id = _private_network(ctx, ec2)
    first_lb = _internal_clb(ctx, elb, subnet_id, sg_id)
    second_lb = _internal_clb(ctx, elb, subnet_id, sg_id)
    policy = ctx.unique_name("sim2real-app-")

    elb.create_app_cookie_stickiness_policy(
        LoadBalancerName=first_lb, PolicyName=policy, CookieName="ordersession")
    created = _app_cookie_policies(elb, first_lb)
    assert created == [{"PolicyName": policy, "CookieName": "ordersession"}], (
        f"the first load balancer lists {created!r} after the create")

    # Positive control: the same name on a different load balancer is a different policy.
    elb.create_app_cookie_stickiness_policy(
        LoadBalancerName=second_lb, PolicyName=policy, CookieName="cartsession")
    second = _app_cookie_policies(elb, second_lb)
    assert second == [{"PolicyName": policy, "CookieName": "cartsession"}], (
        f"the second load balancer lists {second!r}, expected its own policy for cartsession")

    got = _error(lambda: elb.create_app_cookie_stickiness_policy(
        LoadBalancerName=first_lb, PolicyName=policy, CookieName="cartsession"))
    assert got == ("DuplicatePolicyName", f"Policy Name [{policy}] already exists."), (
        f"reusing the policy name on the same load balancer answered {got!r}")

    # The refused create changed nothing: the first policy still names its own cookie.
    kept = _cookie_attribute(elb, first_lb, policy)
    assert kept == [(policy, "AppCookieStickinessPolicyType", [("CookieName", "ordersession")])], (
        f"after the refused duplicate the first policy reads {kept!r}")
    listed = _app_cookie_policies(elb, first_lb)
    assert listed == [{"PolicyName": policy, "CookieName": "ordersession"}], (
        f"after the refused duplicate the first load balancer lists {listed!r}")

    # Once the name is free again on that load balancer, the identical create succeeds.
    elb.delete_load_balancer_policy(LoadBalancerName=first_lb, PolicyName=policy)
    elb.create_app_cookie_stickiness_policy(
        LoadBalancerName=first_lb, PolicyName=policy, CookieName="cartsession")
    replaced = _cookie_attribute(elb, first_lb, policy)
    assert replaced == [(policy, "AppCookieStickinessPolicyType", [("CookieName", "cartsession")])], (
        f"recreating the freed name read back {replaced!r}")
    untouched = _app_cookie_policies(elb, second_lb)
    assert untouched == [{"PolicyName": policy, "CookieName": "cartsession"}], (
        f"the second load balancer's policy moved to {untouched!r} while the first was edited")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
