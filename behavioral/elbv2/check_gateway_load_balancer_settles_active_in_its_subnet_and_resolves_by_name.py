"""gateway-load-balancer-settles-active-in-its-subnet-and-resolves-by-name."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-load-balancer-settles-active-in-its-subnet-and-resolves-by-name"
GROUP = "lifecycle"
SERVICES = ["elbv2"]

_THROTTLES = {"Throttling", "ThrottlingException", "RequestLimitExceeded"}


def _call(fn):
    """Run ``fn``, retrying only a throttle, a bounded number of times."""
    for attempt in range(6):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _THROTTLES or attempt == 5:
                raise
            time.sleep(1.5 * 2 ** attempt)


def _refusal(fn):
    """The (code, message) AWS refuses ``fn`` with; a success raises, naming what came back."""
    try:
        out = _call(fn)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {out!r}")


def _wait_for(read, done, *, what, budget_s):
    """Read until ``done(value)``; raise naming the last value once ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _remove_lb(elb, arn):
    """Delete a load balancer and return once DescribeLoadBalancers no longer finds it."""
    try:
        _call(lambda: elb.delete_load_balancer(LoadBalancerArn=arn))
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "LoadBalancerNotFound":
            raise
    deadline = time.monotonic() + 300
    while True:
        try:
            _call(lambda: elb.describe_load_balancers(LoadBalancerArns=[arn]))
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("load balancer still described 300s after its delete")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Gateway Load Balancer settles in active in the one subnet it was given and resolves by name
    and ARN to the same balancer; once deleted, the same name lookup is refused as not found.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/gateway/gateway-load-balancers.html
    """
    elb = ctx.client("elbv2")
    net = ctx.network()
    subnet = list(net.subnet_ids)[0]
    name = ctx.unique_name("sim2real-gwlb-")[:32].rstrip("-")

    created = _call(lambda: elb.create_load_balancer(
        Name=name, Type="gateway", Subnets=[subnet],
        Tags=[{"Key": "sim2real", "Value": CHECK}]))["LoadBalancers"][0]
    arn = created["LoadBalancerArn"]
    ctx.on_cleanup(lambda a=arn: _remove_lb(elb, a), holds_earlier=True)
    arn_shape = (rf"arn:aws[a-z-]*:elasticloadbalancing:{re.escape(ctx.region)}:"
                 rf"{re.escape(ctx.account)}:loadbalancer/gwy/{re.escape(name)}/[0-9a-f]+")
    assert re.fullmatch(arn_shape, arn), "the created balancer's ARN is not a gateway balancer ARN"
    assert created["Type"] == "gateway", f"created type {created['Type']!r}, expected 'gateway'"

    active = _wait_for(
        lambda: _call(lambda: elb.describe_load_balancers(LoadBalancerArns=[arn]))["LoadBalancers"][0],
        lambda lb: lb["State"]["Code"] == "active",
        what="gateway load balancer active", budget_s=min(600, (ctx.time_left() or 900.0) - 30))
    assert active["LoadBalancerName"] == name, f"described name {active['LoadBalancerName']!r}"
    assert active["VpcId"] == net.vpc_id, "the balancer sits in a VPC other than its subnet's"
    zones = [z["SubnetId"] for z in active["AvailabilityZones"]]
    assert zones == [subnet], f"balancer spans subnets {zones!r}, expected only the one it was given"

    by_name = _call(lambda: elb.describe_load_balancers(Names=[name]))["LoadBalancers"]
    assert [lb["LoadBalancerArn"] for lb in by_name] == [arn], (
        f"a name lookup returned {len(by_name)} balancer(s), not exactly the one created")
    assert by_name[0]["State"]["Code"] == "active", f"by-name state {by_name[0]['State']!r}"

    _remove_lb(elb, arn)
    code, text = _refusal(lambda: elb.describe_load_balancers(Names=[name]))
    assert code == "LoadBalancerNotFound", f"a deleted balancer's name lookup answered {code!r}"
    assert text.startswith("Load balancers '[") and text.endswith("]' not found"), (
        f"a deleted balancer's name lookup was refused with {text!r}")
    assert name in text, "the name-lookup refusal should name the deleted balancer"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
