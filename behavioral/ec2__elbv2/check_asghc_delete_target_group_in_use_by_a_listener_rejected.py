"""asghc-delete-target-group-in-use-by-a-listener-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asghc-delete-target-group-in-use-by-a-listener-rejected"
GROUP = "ordering"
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
    """A target group an NLB listener forwards to cannot be deleted while referenced; deleting
    the listener releases the reference and the identical delete then succeeds.
    """
    elb = ctx.client("elbv2")
    tok = ctx.unique_name("sim2real-asghc-")
    net = _network(ctx, tok)
    tg = _target_group(ctx, tok, net["vpc"])
    lb = _nlb(ctx, tok, net["subnet"])
    listener = _listener(ctx, lb, tg)

    code, msg = _error(lambda: elb.delete_target_group(TargetGroupArn=tg))
    assert code == "ResourceInUse", f"deleting a forwarded-to group was answered {code!r}: {msg!r}"
    expected_msg = f"Target group '{tg}' is currently in use by a listener or a rule"
    assert msg == expected_msg, f"in-use message: expected {expected_msg!r}, got {msg!r}"
    still = elb.describe_target_groups(TargetGroupArns=[tg])["TargetGroups"]
    assert [t["LoadBalancerArns"] for t in still] == [[lb]], (
        f"the refused delete changed the group or its NLB link: {still!r}")

    elb.delete_listener(ListenerArn=listener)
    elb.delete_target_group(TargetGroupArn=tg)
    code, msg = _absent_code(lambda: elb.describe_target_groups(TargetGroupArns=[tg]))
    assert code == "TargetGroupNotFound", f"the group still describes after its delete (got {code!r})"
    expected_gone_msg = "One or more target groups not found"
    assert msg == expected_gone_msg, f"gone message: expected {expected_gone_msg!r}, got {msg!r}"


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) holds; return the result. Raises on the deadline."""
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s. Last: {last!r}")
        time.sleep(interval_s)


def _error(fn) -> tuple[str, str]:
    """(code, message) fn() raises; raises itself when the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _tagspec(kind: str, name: str) -> list[dict]:
    """Tag at create, in the same call."""
    return [{"ResourceType": kind,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": "asghc"}]}]


def _retry_teardown(fn, what: str, *, codes=("DependencyViolation",), timeout_s=None) -> None:
    """Delete, retrying only while a DEPENDENT is still releasing (an ENI, a terminating instance).

    A NotFound is success — the resource is already gone. Any other failure, or one that outlasts
    the deadline, raises so the runner records it in cleanup_detail instead of passing while leaked.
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
                raise AssertionError(f"teardown of {what} failed: {code}: {exc}") from exc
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


def _nlb(ctx, name: str, subnet: str) -> str:
    """An internal NLB in the one subnet. Its cleanup waits until the NLB no longer describes,
    so the subnet's teardown is not spent retrying against the NLB's ENI."""
    elb = ctx.client("elbv2")
    arn = elb.create_load_balancer(Name=name, Type="network", Scheme="internal",
                                   Subnets=[subnet],
                                   Tags=[{"Key": "sim2real", "Value": "asghc"}]
                                   )["LoadBalancers"][0]["LoadBalancerArn"]

    def _delete() -> None:
        _retry_teardown(lambda: elb.delete_load_balancer(LoadBalancerArn=arn), f"nlb {arn}")
        _poll(lambda: _lb_gone(ctx, arn), bool, timeout_s=180.0, interval_s=5.0,
              description=f"nlb {arn} gone")

    ctx.on_cleanup(_delete)
    return arn


def _lb_gone(ctx, arn: str) -> bool:
    try:
        ctx.client("elbv2").describe_load_balancers(LoadBalancerArns=[arn])
    except ClientError as exc:
        return exc.response["Error"]["Code"] == "LoadBalancerNotFound"
    return False


def _listener(ctx, lb: str, tg: str) -> str:
    elb = ctx.client("elbv2")
    arn = elb.create_listener(LoadBalancerArn=lb, Port=44300, Protocol="TCP",
                              DefaultActions=[{"Type": "forward", "TargetGroupArn": tg}]
                              )["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(lambda: _retry_teardown(lambda: elb.delete_listener(ListenerArn=arn),
                                           f"listener {arn}"))
    return arn


def _absent_code(fn) -> tuple[str, str]:
    """(code, message) fn() raises; a success fails the check — for asserting an ABSENCE."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
