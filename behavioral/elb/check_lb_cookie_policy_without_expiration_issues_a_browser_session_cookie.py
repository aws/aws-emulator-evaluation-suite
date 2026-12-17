"""lb-cookie-policy-without-expiration-issues-a-browser-session-cookie."""
from __future__ import annotations

import http.client
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lb-cookie-policy-without-expiration-issues-a-browser-session-cookie"
GROUP = "stickiness"
SERVICES = ["elb"]

_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_INSTANCE_TYPE = "t3.micro"
_TIMED_PERIOD = 60
# A deleted Classic Load Balancer releases its network interfaces some minutes later; the
# gateway, subnet and security groups cannot go until they are gone.
_ENI_RELEASE_WAIT_S = 600.0
# The backend boots, starts its web server and passes two health checks.
_IN_SERVICE_WAIT_S = 600.0
# A new load balancer's DNS name takes a while to resolve and route.
_FIRST_RESPONSE_WAIT_S = 420.0

_BACKEND_USER_DATA = """#!/bin/bash
mkdir -p /srv/site
echo backend-ready > /srv/site/index.html
cd /srv/site
nohup python3 -m http.server 80 >/dev/null 2>&1 &
"""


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


def _public_network(ctx, ec2):
    """A tagged VPC whose one subnet routes to an internet gateway, in a zone offering t3.micro."""
    tag = [{"Key": "sim2real", "Value": CHECK}]
    vpc_id = ec2.create_vpc(
        CidrBlock="10.74.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))

    gateway = ec2.create_internet_gateway(
        TagSpecifications=[{"ResourceType": "internet-gateway", "Tags": tag}])
    igw_id = gateway["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw_id),
                             "InvalidInternetGatewayID.NotFound"))
    ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
    ctx.on_cleanup(_when_elb_enis_released(ec2, vpc_id, _teardown(
        lambda: ec2.detach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id),
        "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound")))

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(
        z["ZoneName"] for z in ec2.describe_availability_zones(Filters=[
            {"Name": "state", "Values": ["available"]},
            {"Name": "zone-type", "Values": ["availability-zone"]},
        ])["AvailabilityZones"] if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_INSTANCE_TYPE}; offerings were {sorted(offered)!r}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.74.1.0/24", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_when_elb_enis_released(ec2, vpc_id, _teardown(
        lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound")))

    route_table = ec2.create_route_table(
        VpcId=vpc_id, TagSpecifications=[{"ResourceType": "route-table", "Tags": tag}])
    rtb_id = route_table["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_route_table(RouteTableId=rtb_id),
                             "InvalidRouteTableID.NotFound"))
    ec2.create_route(RouteTableId=rtb_id, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw_id)
    association = ec2.associate_route_table(RouteTableId=rtb_id, SubnetId=subnet_id)
    ctx.on_cleanup(_teardown(
        lambda: ec2.disassociate_route_table(AssociationId=association["AssociationId"]),
        "InvalidAssociationID.NotFound"))
    return vpc_id, subnet_id


def _security_group(ctx, ec2, vpc_id: str, purpose: str, ingress: list) -> str:
    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name(f"sim2real-{purpose}-"), Description=f"sim2real {purpose}",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}])["GroupId"]
    ctx.on_cleanup(_when_elb_enis_released(ec2, vpc_id, _teardown(
        lambda: ec2.delete_security_group(GroupId=group_id), "InvalidGroup.NotFound")))
    ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=ingress)
    return group_id


def _launch_backend(ctx, ec2, subnet_id: str, sg_id: str) -> str:
    """One t3.micro serving a static page on port 80; terminated and awaited in cleanup."""
    image = ctx.client("ssm").get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    launched = ec2.run_instances(
        ImageId=image, InstanceType=_INSTANCE_TYPE, MinCount=1, MaxCount=1,
        SubnetId=subnet_id, SecurityGroupIds=[sg_id], UserData=_BACKEND_USER_DATA,
        TagSpecifications=[{"ResourceType": "instance",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]},
                           {"ResourceType": "volume",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}])
    instance_id = launched["Instances"][0]["InstanceId"]

    def terminate() -> None:
        ec2.terminate_instances(InstanceIds=[instance_id])
        ec2.get_waiter("instance_terminated").wait(
            InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 200})

    ctx.on_cleanup(_teardown(terminate, "InvalidInstanceID.NotFound"))
    return instance_id


def _wait_in_service(elb, lb_name: str, instance_id: str) -> None:
    deadline = time.monotonic() + _IN_SERVICE_WAIT_S
    while True:
        states = elb.describe_instance_health(
            LoadBalancerName=lb_name, Instances=[{"InstanceId": instance_id}])["InstanceStates"]
        state = states[0]["State"] if states else None
        if state == "InService":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the backend never came InService; last state {states!r}")
        time.sleep(2)


def _fetch(url: str):
    """``(status, [Set-Cookie values])`` for a GET of ``url``; ``None`` when nothing answered."""
    try:
        with urllib.request.urlopen(urllib.request.Request(url), timeout=10) as response:
            return response.status, response.headers.get_all("Set-Cookie") or []
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers.get_all("Set-Cookie") or []
    except (OSError, http.client.HTTPException):
        return None


def _first_ok(url: str) -> list:
    """The Set-Cookie values of the first 200 from ``url``, retrying while the name comes up."""
    deadline = time.monotonic() + _FIRST_RESPONSE_WAIT_S
    last = None
    while True:
        last = _fetch(url)
        if last is not None and last[0] == 200:
            return last[1]
        if time.monotonic() > deadline:
            raise AssertionError(f"{url} never answered 200; last answer {last!r}")
        time.sleep(2)


def _stickiness_cookie(set_cookies: list) -> dict:
    """The AWSELB cookie's attributes, keys lower-cased, the value under ``awselb``."""
    found = [c for c in set_cookies if c.split("=", 1)[0].strip() == "AWSELB"]
    assert len(found) == 1, f"expected one AWSELB cookie, got Set-Cookie {set_cookies!r}"
    attributes = {}
    for part in found[0].split(";"):
        if part.strip():
            key, _, value = part.strip().partition("=")
            attributes[key.lower()] = value
    return attributes


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """An LB cookie stickiness policy created without CookieExpirationPeriod reports period 0 and
    makes the load balancer issue AWSELB as a browser-session cookie, with no Max-Age or Expires.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/classic/elb-sticky-sessions.html
    """
    ec2 = ctx.client("ec2")
    elb = ctx.client("elb")
    vpc_id, subnet_id = _public_network(ctx, ec2)
    lb_sg = _security_group(ctx, ec2, vpc_id, "clb", [
        {"IpProtocol": "tcp", "FromPort": port, "ToPort": port,
         "IpRanges": [{"CidrIp": cidr} for cidr in ctx.ingress_cidrs()]} for port in (80, 8080)])
    backend_sg = _security_group(ctx, ec2, vpc_id, "web", [
        {"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
         "UserIdGroupPairs": [{"GroupId": lb_sg}]}])
    instance_id = _launch_backend(ctx, ec2, subnet_id, backend_sg)

    lb_name = ctx.unique_name("sim2real-clb-")
    created = elb.create_load_balancer(
        LoadBalancerName=lb_name, Subnets=[subnet_id], SecurityGroups=[lb_sg],
        Listeners=[{"Protocol": "HTTP", "LoadBalancerPort": port,
                    "InstanceProtocol": "HTTP", "InstancePort": 80} for port in (80, 8080)],
        Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: elb.delete_load_balancer(LoadBalancerName=lb_name))
    dns_name = created["DNSName"]
    elb.configure_health_check(LoadBalancerName=lb_name, HealthCheck={
        "Target": "HTTP:80/index.html", "Interval": 10, "Timeout": 5,
        "HealthyThreshold": 2, "UnhealthyThreshold": 2})

    session_policy = ctx.unique_name("sim2real-session-")
    timed_policy = ctx.unique_name("sim2real-timed-")
    elb.create_lb_cookie_stickiness_policy(LoadBalancerName=lb_name, PolicyName=session_policy)
    elb.create_lb_cookie_stickiness_policy(
        LoadBalancerName=lb_name, PolicyName=timed_policy, CookieExpirationPeriod=_TIMED_PERIOD)
    elb.set_load_balancer_policies_of_listener(
        LoadBalancerName=lb_name, LoadBalancerPort=80, PolicyNames=[session_policy])
    elb.set_load_balancer_policies_of_listener(
        LoadBalancerName=lb_name, LoadBalancerPort=8080, PolicyNames=[timed_policy])

    described = elb.describe_load_balancers(LoadBalancerNames=[lb_name])
    listed = described["LoadBalancerDescriptions"][0]["Policies"]["LBCookieStickinessPolicies"]
    by_name = {p["PolicyName"]: p.get("CookieExpirationPeriod") for p in listed}
    assert by_name == {session_policy: 0, timed_policy: _TIMED_PERIOD}, (
        f"DescribeLoadBalancers lists LB cookie policies {listed!r}, expected the one created "
        f"without a period at 0 and the other at {_TIMED_PERIOD}")
    policies = elb.describe_load_balancer_policies(
        LoadBalancerName=lb_name, PolicyNames=[session_policy, timed_policy])["PolicyDescriptions"]
    attributes = {p["PolicyName"]: [(a["AttributeName"], a["AttributeValue"])
                                    for a in p["PolicyAttributeDescriptions"]] for p in policies}
    assert attributes == {session_policy: [("CookieExpirationPeriod", "0")],
                          timed_policy: [("CookieExpirationPeriod", str(_TIMED_PERIOD))]}, (
        f"DescribeLoadBalancerPolicies reports attributes {attributes!r}")

    elb.register_instances_with_load_balancer(
        LoadBalancerName=lb_name, Instances=[{"InstanceId": instance_id}])
    _wait_in_service(elb, lb_name, instance_id)

    # The listener whose policy has no period: the cookie carries no lifetime at all.
    session_cookies = _first_ok(ctx.endpoint_url(f"http://{dns_name}/"))
    session = _stickiness_cookie(session_cookies)
    assert session.get("awselb"), f"the AWSELB cookie on port 80 has no value: {session_cookies!r}"
    assert set(session) == {"awselb", "path"} and session["path"] == "/", (
        f"the AWSELB cookie of the policy without a period carries {sorted(session)!r} "
        f"(Set-Cookie {session_cookies!r}); a browser-session cookie has no Max-Age or Expires")

    # Twin listener on the same backend: its policy's period is the cookie's Max-Age.
    timed_cookies = _first_ok(ctx.endpoint_url(f"http://{dns_name}:8080/"))
    timed = _stickiness_cookie(timed_cookies)
    assert timed.get("awselb"), f"the AWSELB cookie on port 8080 has no value: {timed_cookies!r}"
    assert set(timed) == {"awselb", "path", "max-age"}, (
        f"the AWSELB cookie of the {_TIMED_PERIOD}s policy carries {sorted(timed)!r} "
        f"(Set-Cookie {timed_cookies!r})")
    assert timed["max-age"] == str(_TIMED_PERIOD), (
        f"the AWSELB cookie of the {_TIMED_PERIOD}s policy has Max-Age {timed['max-age']!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
