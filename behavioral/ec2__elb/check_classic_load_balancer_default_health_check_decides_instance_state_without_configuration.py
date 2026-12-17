"""classic-load-balancer-default-health-check-decides-instance-state-without-configuration."""
from __future__ import annotations

import base64
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "classic-load-balancer-default-health-check-decides-instance-state-without-configuration"
GROUP = "health-check"
SERVICES = ["ec2", "elb"]

_TAG = [{"Key": "sim2real", "Value": "clb-default-health"}]
_CIDR = "10.72.0.0/16"
_TYPE = "t3.micro"
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_SERVE_8080 = "#!/bin/bash\nnohup python3 -m http.server 8080 --directory /tmp >/dev/null 2>&1 &\n"
_SERVE_NOTHING = "#!/bin/bash\ntrue\n"


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_with_dependents(fn, *not_found):
    """Retry a VPC-scoped delete while a released network interface still holds it."""

    def run_undo():
        delay = 2.0
        for attempt in range(10):
            try:
                fn()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code in not_found:
                    return
                if code != "DependencyViolation" or attempt == 9:
                    raise
            time.sleep(delay)
            delay = min(delay * 2, 40.0)

    return run_undo


def _until(read, done, what, budget_s):
    """Poll ``read()`` until ``done(value)``, backing off from 2 s; raise naming the last value."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f} s; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
        value = read()
    return value


def _instance_states(ec2, ids):
    """State name per instance id; an id DescribeInstances does not know yet is left out."""
    found = {}
    for iid in ids:
        try:
            res = ec2.describe_instances(InstanceIds=[iid])["Reservations"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
                continue
            raise
        for r in res:
            for i in r["Instances"]:
                found[i["InstanceId"]] = i["State"]["Name"]
    return found


def _zone(ec2):
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available Availability Zone offers {_TYPE}; offerings were {sorted(offered)!r}"
    return usable[0]


def _network(ctx, ec2):
    vpc = ec2.create_vpc(
        CidrBlock=_CIDR, TagSpecifications=[{"ResourceType": "vpc", "Tags": _TAG}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_delete_with_dependents(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.72.1.0/24", AvailabilityZone=_zone(ec2),
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _TAG}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_delete_with_dependents(lambda: ec2.delete_subnet(SubnetId=subnet),
                                           "InvalidSubnetID.NotFound"))
    groups = {}
    for role in ("lb", "backend"):
        gid = ec2.create_security_group(
            GroupName=ctx.unique_name(f"sim2real-clb-{role}-"), VpcId=vpc,
            Description=f"sim2real classic lb default health {role}",
            TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAG}])["GroupId"]
        ctx.on_cleanup(_delete_with_dependents(lambda g=gid: ec2.delete_security_group(GroupId=g),
                                               "InvalidGroup.NotFound"))
        groups[role] = gid
    # The backend admits the health check port from inside the VPC only.
    ec2.authorize_security_group_ingress(
        GroupId=groups["backend"],
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": 8080, "ToPort": 8080,
                        "IpRanges": [{"CidrIp": _CIDR}]}])
    return subnet, groups


def _launch(ctx, ec2, ami, subnet, sg, user_data):
    iid = ec2.run_instances(
        ImageId=ami, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet,
        SecurityGroupIds=[sg], UserData=base64.b64encode(user_data.encode()).decode(),
        TagSpecifications=[{"ResourceType": "instance", "Tags": _TAG},
                           {"ResourceType": "volume", "Tags": _TAG}])["Instances"][0]["InstanceId"]

    def terminate(i=iid):
        ec2.terminate_instances(InstanceIds=[i])
        _until(lambda: _instance_states(ec2, [i]), lambda s: s.get(i) in (None, "terminated"),
               "the instance terminated", 300)

    ctx.on_cleanup(_teardown(terminate, "InvalidInstanceID.NotFound"))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", iid), f"instance id {iid!r} has no i- form"
    return iid


def _delete_lb(elb, name):
    elb.delete_load_balancer(LoadBalancerName=name)
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        try:
            elb.describe_load_balancers(LoadBalancerNames=[name])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"load balancer {name!r} still described 120 s after its delete")


def _health(elb, name):
    states = elb.describe_instance_health(LoadBalancerName=name)["InstanceStates"]
    return {s["InstanceId"]: (s["State"], s["ReasonCode"]) for s in states}


@tags(
    "axis:happy-path",
    "concern:representation",
    "cap:c4",
    "plane:control",
)
def run(ctx) -> None:
    """A Classic Load Balancer created with no health check gets a default TCP check on the
    listener's instance port, which alone moves an instance answering there InService while a
    twin with nothing listening stays OutOfService.
    """
    ec2 = ctx.client("ec2")
    elb = ctx.client("elb")
    ami = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", ami), f"AMI parameter held {ami!r}, not an ami- id"
    subnet, groups = _network(ctx, ec2)

    name = ctx.unique_name("s2r-clb-dh-").replace("_", "-")[:32].rstrip("-")
    elb.create_load_balancer(
        LoadBalancerName=name, Scheme="internal", Subnets=[subnet], SecurityGroups=[groups["lb"]],
        Listeners=[{"Protocol": "HTTP", "LoadBalancerPort": 80,
                    "InstanceProtocol": "HTTP", "InstancePort": 8080}], Tags=_TAG)
    ctx.on_cleanup(_teardown(lambda: _delete_lb(elb, name), "LoadBalancerNotFound"))

    default = elb.describe_load_balancers(
        LoadBalancerNames=[name])["LoadBalancerDescriptions"][0]["HealthCheck"]
    expected = {"Target": "TCP:8080", "Interval": 30, "Timeout": 5,
                "UnhealthyThreshold": 2, "HealthyThreshold": 10}
    assert default == expected, (
        f"a load balancer created with an HTTP 80 -> 8080 listener and no health check reported "
        f"{default!r}, expected the default {expected!r}"
    )

    serving = _launch(ctx, ec2, ami, subnet, groups["backend"], _SERVE_8080)
    silent = _launch(ctx, ec2, ami, subnet, groups["backend"], _SERVE_NOTHING)
    _until(lambda: _instance_states(ec2, [serving, silent]),
           lambda s: s == {serving: "running", silent: "running"}, "both instances running", 300)
    elb.register_instances_with_load_balancer(
        LoadBalancerName=name, Instances=[{"InstanceId": serving}, {"InstanceId": silent}])

    left = ctx.time_left()
    left = 1200.0 if left is None else left
    health = _until(lambda: _health(elb, name), lambda h: h.get(serving, ("", ""))[0] == "InService",
                    "the instance serving port 8080 InService under the default health check",
                    max(60.0, min(900.0, left - 240.0)))

    assert health.get(silent) == ("OutOfService", "Instance"), (
        f"once its twin was InService, the instance with nothing listening reported "
        f"{health.get(silent)!r}, expected ('OutOfService', 'Instance')"
    )
    assert set(health) == {serving, silent}, (
        f"instance health listed {len(health)} instance(s), expected exactly the two registered"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
