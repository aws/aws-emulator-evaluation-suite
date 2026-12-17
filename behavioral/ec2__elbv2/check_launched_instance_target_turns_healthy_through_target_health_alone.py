"""launched-instance-target-turns-healthy-through-target-health-alone."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launched-instance-target-turns-healthy-through-target-health-alone"
GROUP = "target-health"
SERVICES = ["ec2", "elbv2"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_PORT = 8080
_SERVER = (
    "#!/bin/bash\n"
    "mkdir -p /srv/hc && echo ready > /srv/hc/index.html\n"
    f"cd /srv/hc && nohup python3 -m http.server {_PORT} >/dev/null 2>&1 &\n"
)
_TAG = {"Key": "sim2real", "Value": "launched-target-health"}
# The (State, Reason) pairs a target that boots and then serves may pass through.
_ALLOWED = {
    ("initial", "Elb.RegistrationInProgress"),
    ("initial", "Elb.InitialHealthChecking"),
    ("unhealthy", "Target.FailedHealthChecks"),
    ("unhealthy", "Target.Timeout"),
    ("unhealthy", "Target.ResponseCodeMismatch"),
    ("healthy", None),
}


def _deadline(ctx, cap: float, floor: float = 30.0) -> float:
    left = ctx.time_left()
    span = cap if left is None else max(floor, min(cap, left - 30.0))
    return time.monotonic() + span


def _terminate(ctx, ec2, instance_id: str) -> None:
    """Terminate the instance and poll until it reads terminated."""
    try:
        ec2.terminate_instances(InstanceIds=[instance_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return
        raise
    deadline = _deadline(ctx, 420.0)
    while True:
        try:
            res = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
                return
            raise
        states = [i["State"]["Name"] for r in res for i in r["Instances"]]
        if states in ([], ["terminated"]):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still {states!r} after terminate")
        time.sleep(2)


def _delete_lb(ctx, elb, arn: str) -> None:
    """Delete the load balancer and poll until it reads not found."""
    try:
        elb.delete_load_balancer(LoadBalancerArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "LoadBalancerNotFound":
            raise
    deadline = _deadline(ctx, 300.0)
    while True:
        try:
            elb.describe_load_balancers(LoadBalancerArns=[arn])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("load balancer still listed after its delete")
        time.sleep(2)


def _delete_tg(elb, arn: str) -> None:
    delay = 2.0
    for attempt in range(8):
        try:
            elb.delete_target_group(TargetGroupArn=arn)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "TargetGroupNotFound":
                return
            if code != "ResourceInUse" or attempt == 7:
                raise
            time.sleep(delay)  # the deleted load balancer still releases its listener
            delay = min(delay * 2, 20.0)


def _zones(ec2, want: str, net) -> list[str]:
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [want]}],
        )["InstanceTypeOfferings"]
    }
    available = {
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    }
    usable = [z for z in net.availability_zones if z in offered and z in available]
    assert len(usable) >= 2, f"fewer than two network zones offer {want!r}: {usable!r}"
    return usable


def _register(elb, tg_arn: str, targets: list) -> None:
    """Register, retrying while a just-launched instance is not yet visible to ELB."""
    delay = 2.0
    for attempt in range(10):
        try:
            elb.register_targets(TargetGroupArn=tg_arn, Targets=targets)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidTarget" or attempt == 9:
                raise
            time.sleep(delay)  # RunInstances is eventually consistent for other services
            delay = min(delay * 1.6, 10.0)


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An instance registered as soon as ELB accepts it after RunInstances moves only through documented
    initial and unhealthy states to healthy, observed through DescribeTargetHealth alone, then stays healthy.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/target-group-health-checks.html
    """
    ec2 = ctx.client("ec2")
    elb = ctx.client("elbv2")
    net = ctx.network()
    want = "t3.micro"
    zones = _zones(ec2, want, net)
    subnets = [net.subnets[z] for z in zones[:2]]
    sg = net.security_group_id

    tg_name = ctx.unique_name("sim2real-pt-")
    tg = elb.create_target_group(
        Name=tg_name, Protocol="HTTP", Port=_PORT, VpcId=net.vpc_id, TargetType="instance",
        HealthCheckPath="/", HealthCheckIntervalSeconds=5, HealthCheckTimeoutSeconds=2,
        HealthyThresholdCount=2, UnhealthyThresholdCount=2, Tags=[_TAG],
    )["TargetGroups"][0]
    tg_arn = tg["TargetGroupArn"]
    ctx.on_cleanup(lambda: _delete_tg(elb, tg_arn))
    assert re.fullmatch(
        rf"arn:aws[\w-]*:elasticloadbalancing:{ctx.region}:\d{{12}}:targetgroup/{tg_name}/[0-9a-f]{{16}}",
        tg_arn,
    ), f"target group ARN has an unexpected shape: {tg_arn!r}"

    lb_name = ctx.unique_name("sim2real-pt-")
    lb_arn = elb.create_load_balancer(
        Name=lb_name, Subnets=subnets, SecurityGroups=[sg], Scheme="internal",
        Type="application", Tags=[_TAG],
    )["LoadBalancers"][0]["LoadBalancerArn"]
    ctx.on_cleanup(lambda: _delete_lb(ctx, elb, lb_arn), holds_earlier=True)
    assert re.fullmatch(
        rf"arn:aws[\w-]*:elasticloadbalancing:{ctx.region}:\d{{12}}:loadbalancer/app/{lb_name}/[0-9a-f]{{16}}",
        lb_arn,
    ), f"load balancer ARN has an unexpected shape: {lb_arn!r}"
    elb.create_listener(
        LoadBalancerArn=lb_arn, Protocol="HTTP", Port=80,
        DefaultActions=[{"Type": "forward", "TargetGroupArn": tg_arn}],
    )

    ami = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    inst = ec2.run_instances(
        ImageId=ami, InstanceType=want, MinCount=1, MaxCount=1, UserData=_SERVER,
        NetworkInterfaces=[{
            "DeviceIndex": 0, "SubnetId": subnets[0], "Groups": [sg],
            "AssociatePublicIpAddress": False,
        }],
        TagSpecifications=[
            {"ResourceType": "instance", "Tags": [_TAG, {"Key": "Name", "Value": lb_name}]},
            {"ResourceType": "volume", "Tags": [_TAG]},
        ],
    )["Instances"][0]
    instance_id = inst["InstanceId"]
    ctx.on_cleanup(lambda: _terminate(ctx, ec2, instance_id), holds_earlier=True)
    assert re.fullmatch(r"i-[0-9a-f]{17}", instance_id), f"instance id shape: {instance_id!r}"

    # Register as soon as ELB accepts the new instance; from here only ELB is read.
    _register(elb, tg_arn, [{"Id": instance_id, "Port": _PORT}])

    seen: list[tuple] = []
    deadline = _deadline(ctx, 900.0)
    delay = 2.0
    while True:
        descs = elb.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]
        assert [(d["Target"]["Id"], d["Target"]["Port"]) for d in descs] == [(instance_id, _PORT)], (
            f"the group lists {[d['Target'] for d in descs]!r}, not the one registered instance"
        )
        health = descs[0]["TargetHealth"]
        pair = (health["State"], health.get("Reason"))
        if not seen or seen[-1] != pair:
            seen.append(pair)
        if pair[0] == "healthy":
            break
        assert time.monotonic() < deadline, f"target never turned healthy; states seen {seen!r}"
        time.sleep(delay)  # poll-interval: backs off from 2 s to keep the read count bounded
        delay = min(delay * 1.4, 10.0)

    # The poll stops at the first healthy read, so healthy ends the sequence; it must open on initial.
    assert seen[0][0] == "initial", f"the first read was not an initial state; sequence {seen!r}"
    strays = [p for p in seen if p not in _ALLOWED]
    assert not strays, f"the target passed through undocumented states {strays!r}; sequence {seen!r}"
    assert descs[0]["TargetHealth"] == {"State": "healthy"}, (
        f"a healthy target carries extra detail: {descs[0]['TargetHealth']!r}"
    )
    assert descs[0]["HealthCheckPort"] == str(_PORT), (
        f"health check port read {descs[0].get('HealthCheckPort')!r}, expected the target port"
    )

    # Healthy is held: further reads return the same answer.
    for _ in range(3):
        again = elb.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]
        assert [d["TargetHealth"] for d in again] == [{"State": "healthy"}], (
            f"the healthy target regressed on a later read: {again!r}; sequence {seen!r}"
        )
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
