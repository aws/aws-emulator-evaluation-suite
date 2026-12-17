"""strictest-desync-mode-answers-400-to-a-get-with-content-length-that-monitor-forwards."""
from __future__ import annotations

import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "strictest-desync-mode-answers-400-to-a-get-with-content-length-that-monitor-forwards"
GROUP = "data-plane"
SERVICES = ["elb"]

_DESYNC_KEY = "elb.http.desyncmitigationmode"
_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_INSTANCE_TYPE = "t3.micro"
_OWNER_TAG = [{"Key": "sim2real", "Value": "clb-desync-mode"}]
# One instance boot, one health transition and one attribute rollout per mode.
_PROVISION_BUDGET_S = 600
_NETWORK_RELEASE_S = 600

_SERVER = """#!/bin/bash
cat >/opt/answer.py <<'EOF'
import http.server


class Answer(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        body = {marker!r}.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


http.server.ThreadingHTTPServer(("", 80), Answer).serve_forever()
EOF
nohup python3 /opt/answer.py >/dev/null 2>&1 &
"""


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bounded(ctx, seconds):
    """A monotonic deadline no later than the runner's own stop."""
    left = ctx.time_left()
    if left is not None:
        seconds = min(seconds, max(1.0, left - 10.0))
    return time.monotonic() + seconds


def _wait_for(ctx, probe, done, what, *, budget_s=_PROVISION_BUDGET_S):
    """Read until ``done`` holds, backing off from 1 s to 15 s between reads."""
    deadline = _bounded(ctx, budget_s)
    pause = 1.0
    while True:
        seen = probe()
        if done(seen):
            return seen
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} did not happen; last observation {seen!r}")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _release_then(ctx, ec2, eni_filter, undo, not_found):
    """Wait until no network interface matches ``eni_filter``, then delete once.

    A deleted load balancer or instance frees its interfaces some time after the call returns.
    """
    _wait_for(ctx, lambda: ec2.describe_network_interfaces(Filters=eni_filter)["NetworkInterfaces"],
              lambda enis: not enis, f"release of the network interfaces matching {eni_filter!r}",
              budget_s=_NETWORK_RELEASE_S)
    _teardown(undo, not_found)()


def _get(ctx, url, headers=None):
    """``(status, body)`` of one unsigned GET, an HTTP error status included."""
    target, route = ctx.endpoint_route(url)
    req = urllib.request.Request(target, headers={**(headers or {}), **route})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError) as exc:
        return None, type(exc).__name__


def _sample(ctx, url, headers, n=4):
    return [_get(ctx, url, headers) for _ in range(n)]


def _set_mode(elb, name, mode):
    elb.modify_load_balancer_attributes(
        LoadBalancerName=name,
        LoadBalancerAttributes={"AdditionalAttributes": [{"Key": _DESYNC_KEY, "Value": mode}]},
    )


def _stored_mode(elb, name):
    attrs = elb.describe_load_balancer_attributes(LoadBalancerName=name)["LoadBalancerAttributes"]
    return {a["Key"]: a["Value"] for a in attrs.get("AdditionalAttributes", [])}.get(_DESYNC_KEY)


def _network(ctx, ec2):
    """A public VPC of its own: gateway, default route, one subnet and two security groups."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone in {ctx.region} offers {_INSTANCE_TYPE}"

    vpc = ec2.create_vpc(CidrBlock="10.142.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": _OWNER_TAG}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _release_then(
        ctx, ec2, [{"Name": "vpc-id", "Values": [vpc]}],
        lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))

    igw = ec2.create_internet_gateway(TagSpecifications=[
        {"ResourceType": "internet-gateway", "Tags": _OWNER_TAG}])["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw),
                             "InvalidInternetGatewayID.NotFound"))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(_teardown(lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc),
                             "InvalidInternetGatewayID.NotFound", "Gateway.NotAttached"))
    main_rt = ec2.describe_route_tables(Filters=[
        {"Name": "vpc-id", "Values": [vpc]},
        {"Name": "association.main", "Values": ["true"]}])["RouteTables"][0]["RouteTableId"]
    ec2.create_route(RouteTableId=main_rt, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)

    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.142.7.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=[{"ResourceType": "subnet", "Tags": _OWNER_TAG}],
                               )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _release_then(
        ctx, ec2, [{"Name": "subnet-id", "Values": [subnet]}],
        lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))

    groups = []
    for purpose in ("front", "back"):
        gid = ec2.create_security_group(
            GroupName=ctx.unique_name(f"sim2real-behav-desync-{purpose}-"),
            Description=f"sim2real desync mode {purpose} end", VpcId=vpc,
            TagSpecifications=[{"ResourceType": "security-group", "Tags": _OWNER_TAG}])["GroupId"]
        ctx.on_cleanup(lambda g=gid: _release_then(
            ctx, ec2, [{"Name": "group-id", "Values": [g]}],
            lambda: ec2.delete_security_group(GroupId=g), "InvalidGroup.NotFound"))
        groups.append(gid)
    front, back = groups
    ec2.authorize_security_group_ingress(GroupId=front, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
         "IpRanges": [{"CidrIp": c} for c in ctx.ingress_cidrs()]}])
    ec2.authorize_security_group_ingress(GroupId=back, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
         "UserIdGroupPairs": [{"GroupId": front}]}])
    return subnet, front, back


def _backend(ctx, ec2, subnet, group, marker):
    """One instance answering every GET with ``marker``; terminated and awaited at cleanup."""
    image = ctx.client("ssm").get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    tags_ = _OWNER_TAG + [{"Key": "Name", "Value": ctx.unique_name("sim2real-behav-desync-")}]
    iid = ec2.run_instances(
        ImageId=image, InstanceType=_INSTANCE_TYPE, MinCount=1, MaxCount=1,
        SubnetId=subnet, SecurityGroupIds=[group], UserData=_SERVER.format(marker=marker),
        TagSpecifications=[{"ResourceType": "instance", "Tags": tags_},
                           {"ResourceType": "volume", "Tags": tags_}])["Instances"][0]["InstanceId"]

    def _terminate():
        _teardown(lambda: ec2.terminate_instances(InstanceIds=[iid]), "InvalidInstanceID.NotFound")()
        ec2.get_waiter("instance_terminated").wait(
            InstanceIds=[iid], WaiterConfig={"Delay": 2, "MaxAttempts": 120})

    ctx.on_cleanup(_terminate)
    ec2.get_waiter("instance_running").wait(
        InstanceIds=[iid], WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    return iid


def _load_balancer(ctx, elb, subnet, group):
    name = ctx.unique_name("sim2real-desync-")[:32].rstrip("-")
    dns = elb.create_load_balancer(
        LoadBalancerName=name, Scheme="internet-facing", Subnets=[subnet], SecurityGroups=[group],
        Listeners=[{"Protocol": "HTTP", "LoadBalancerPort": 80,
                    "InstanceProtocol": "HTTP", "InstancePort": 80}],
        Tags=_OWNER_TAG)["DNSName"]
    ctx.on_cleanup(_teardown(lambda: elb.delete_load_balancer(LoadBalancerName=name),
                             "LoadBalancerNotFound"))
    return name, dns


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """In strictest desync mode the load balancer answers 400 itself to a GET carrying Content-Length
    while forwarding a compliant GET; in monitor mode the same request reaches the backend."""
    ec2 = ctx.client("ec2")
    elb = ctx.client("elb")
    marker = ctx.unique_name("desync-backend-")
    subnet, front, back = _network(ctx, ec2)
    iid = _backend(ctx, ec2, subnet, back, marker)
    name, dns = _load_balancer(ctx, elb, subnet, front)
    assert not (p := ctx.published_url_mismatch(f"http://{dns}", labels=(ctx.region, "elb"))), p
    url = f"http://{dns}/"

    initial = _stored_mode(elb, name)
    assert initial == "defensive", (
        f"a new load balancer reported desync mode {initial!r}, expected 'defensive'"
    )
    elb.configure_health_check(LoadBalancerName=name, HealthCheck={
        "Target": "HTTP:80/", "Interval": 5, "Timeout": 2,
        "UnhealthyThreshold": 2, "HealthyThreshold": 2})
    elb.register_instances_with_load_balancer(LoadBalancerName=name, Instances=[{"InstanceId": iid}])
    _wait_for(ctx, lambda: elb.describe_instance_health(LoadBalancerName=name)["InstanceStates"][0]["State"],
              lambda s: s == "InService", f"instance behind {name} going InService")

    plain = {"X-Probe": "plain"}
    # A GET that declares a zero-length body: RFC 7230 non-compliant, and no security risk.
    with_length = {"X-Probe": "plain", "Content-Length": "0"}
    ok = [(200, marker)] * 4

    _set_mode(elb, name, "strictest")
    stored = _stored_mode(elb, name)
    assert stored == "strictest", f"after setting strictest the stored desync mode is {stored!r}"
    blocked = _wait_for(
        ctx, lambda: (_sample(ctx, url, plain), _sample(ctx, url, with_length)),
        lambda pair: pair[0] == ok and all(s == 400 for s, _ in pair[1]),
        "strictest mode answering 400 to the GET with Content-Length while forwarding the plain GET")
    assert all(marker not in body for _, body in blocked[1]), (
        f"a request refused in strictest mode still carried the backend's answer: {blocked[1]!r}"
    )

    _set_mode(elb, name, "monitor")
    stored = _stored_mode(elb, name)
    assert stored == "monitor", f"after setting monitor the stored desync mode is {stored!r}"
    forwarded = _wait_for(
        ctx, lambda: _sample(ctx, url, with_length), lambda got: got == ok,
        "monitor mode forwarding the GET with Content-Length to the backend")
    assert forwarded == ok, f"monitor mode answered {forwarded!r}, expected {ok!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
