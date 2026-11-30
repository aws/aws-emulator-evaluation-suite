"""asghc-target-group-health-check-port-out-of-range-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asghc-target-group-health-check-port-out-of-range-rejected"
GROUP = "health-check-bounds"
SERVICES = ["ec2", "elbv2"]

#: Teardown waits on dependents releasing: instance ENIs after termination, the NLB's ENI after
#: its delete (measured: 26 s), a target group still referenced by a listener.
_TEARDOWN_DEADLINE_S = 600

#: The stack's health check, verbatim: HTTP on :4000 at /health-check, 20 s / 10 s, 2 healthy,
#: 10 unhealthy.
_HC = {
    "HealthCheckEnabled": True,
    "HealthCheckProtocol": "HTTP",
    "HealthCheckPort": "4000",
    "HealthCheckPath": "/health-check",
    "HealthCheckIntervalSeconds": 20,
    "HealthCheckTimeoutSeconds": 10,
    "HealthyThresholdCount": 2,
    "UnhealthyThresholdCount": 10,
}


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """A health-check port outside 1-65535 is refused on modify and the stored port stays 4000;
    moving the check to "traffic-port" is accepted and round-trips as the literal. HealthCheckPort
    is a string in the model, so the range rule is the service's, not the SDK's.
    """
    elb = ctx.client("elbv2")
    tok = ctx.unique_name("sim2real-asghc-")
    net = _network(ctx, tok)
    arn = _target_group(ctx, tok, net["vpc"])

    code, msg = _error(lambda: elb.modify_target_group(TargetGroupArn=arn,
                                                       HealthCheckPort="70000"))
    assert code == "ValidationError", f"health-check port 70000 was answered {code!r}: {msg!r}"
    assert msg == "Health check port '70000' must be within '1-65535' or 'traffic-port'", f"health-check port 70000 refusal message: {msg!r}"
    tg = elb.describe_target_groups(TargetGroupArns=[arn])["TargetGroups"][0]
    assert tg["HealthCheckPort"] == "4000", f"the refused modify changed the port: {tg['HealthCheckPort']!r}"

    elb.modify_target_group(TargetGroupArn=arn, HealthCheckPort="traffic-port")
    tg = elb.describe_target_groups(TargetGroupArns=[arn])["TargetGroups"][0]
    assert tg["HealthCheckPort"] == "traffic-port", (
        f"traffic-port should round-trip as the literal: {tg['HealthCheckPort']!r}")


def _error(fn) -> tuple[str, str]:
    """(code, message) fn() raises; raises itself when the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _tagspec(kind: str, name: str) -> list[dict]:
    """Tag at create, in the same call, so the resource is identifiable for cleanup."""
    return [{"ResourceType": kind,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": "asghc"}]}]


def _retry_teardown(fn, what: str, *, codes=("DependencyViolation",), timeout_s=None) -> None:
    """Delete, retrying only while a DEPENDENT is still releasing (an ENI, a terminating instance).

    A NotFound is success (the resource is already gone); any other failure raises, so the leak
    is reported.
    """
    deadline = time.monotonic() + (timeout_s or _TEARDOWN_DEADLINE_S)
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code:
                return
            if code not in codes or time.monotonic() >= deadline:
                raise
        time.sleep(5)


def _usable_az(ctx, itype: str = "t3.micro") -> str:
    """An AZ that is available AND offers the instance type — both halves are load-bearing."""
    ec2 = ctx.client("ec2")
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [itype]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available AZ offers {itype!r}; offerings were {sorted(offered)!r}"
    return usable[0]


def _network(ctx, tok: str, cidr: str = "172.25.0.0/16", subnet_cidr: str = "172.25.0.0/23") -> dict:
    """The stack's VPC and its one isolated /23 subnet (no IGW, no NAT), torn down in reverse."""
    ec2 = ctx.client("ec2")
    az = _usable_az(ctx)
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_tagspec("vpc", tok))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_teardown(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock=subnet_cidr, AvailabilityZone=az,
                               TagSpecifications=_tagspec("subnet", tok))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _retry_teardown(lambda: ec2.delete_subnet(SubnetId=subnet),
                                           f"subnet {subnet}"))
    return {"vpc": vpc, "subnet": subnet, "az": az, "cidr": cidr, "subnet_cidr": subnet_cidr}


def _target_group(ctx, name: str, vpc: str, **overrides) -> str:
    """The stack's NLB target group: TCP 44300, instance targets, HTTP health check on :4000."""
    elb = ctx.client("elbv2")
    kw = dict(_HC)
    kw.update(overrides)
    arn = elb.create_target_group(Name=name, Protocol="TCP", Port=44300, VpcId=vpc,
                                  TargetType="instance",
                                  Tags=[{"Key": "sim2real", "Value": "asghc"}],
                                  **kw)["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(lambda: _retry_teardown(lambda: elb.delete_target_group(TargetGroupArn=arn),
                                           f"target group {arn}", codes=("ResourceInUse",)))
    return arn


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
