"""register-alb-target-without-a-listener-on-the-group-port-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-alb-target-without-a-listener-on-the-group-port-rejected"
GROUP = "validation"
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


def _expect_arn(ctx, arn, resource, what):
    """Fail unless ``arn`` is a load-balancing ARN of this account and Region ending in ``resource``."""
    head = rf"arn:aws[a-z-]*:elasticloadbalancing:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
    assert re.fullmatch(head + resource, arn), f"the {what} ARN does not have the {what} ARN shape"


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


def _remove_target_group(elb, arn):
    """Delete a target group, waiting out ResourceInUse while its load balancer is going away."""
    for attempt in range(10):
        try:
            _call(lambda: elb.delete_target_group(TargetGroupArn=arn))
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "TargetGroupNotFound":
                return
            if code != "ResourceInUse" or attempt == 9:
                raise
            time.sleep(min(2 * 2 ** attempt, 20))


def _remove_listener(elb, arn):
    try:
        _call(lambda: elb.delete_listener(ListenerArn=arn))
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ListenerNotFound":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An Application Load Balancer is refused as a target of an alb target group whose port none of
    its listeners uses, accepted where a listener matches, and accepted once a listener is added.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/network/application-load-balancer-target.html
    """
    elb = ctx.client("elbv2")
    net = ctx.network()
    subnets = list(net.subnet_ids)[:2]
    label = [{"Key": "sim2real", "Value": CHECK}]
    answer = [{"Type": "fixed-response",
               "FixedResponseConfig": {"StatusCode": "200", "ContentType": "text/plain"}}]

    name = ctx.unique_name("sim2real-port-alb-")[:32].rstrip("-")
    alb_arn = _call(lambda: elb.create_load_balancer(
        Name=name, Type="application", Scheme="internal", Subnets=subnets,
        SecurityGroups=[net.security_group_id], Tags=label))["LoadBalancers"][0]["LoadBalancerArn"]
    ctx.on_cleanup(lambda a=alb_arn: _remove_lb(elb, a), holds_earlier=True)
    _expect_arn(ctx, alb_arn, rf"loadbalancer/app/{re.escape(name)}/[0-9a-f]+", "ALB")
    listener_shape = "listener/" + re.escape(alb_arn.split(":loadbalancer/", 1)[1]) + "/[0-9a-f]+"

    listener = _call(lambda: elb.create_listener(
        LoadBalancerArn=alb_arn, Protocol="HTTP", Port=80, DefaultActions=answer,
        Tags=label))["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(lambda a=listener: _remove_listener(elb, a))
    _expect_arn(ctx, listener, listener_shape, "port-80 listener")

    groups = {}
    for port in (80, 8080):
        tg_name = ctx.unique_name(f"sim2real-p{port}-")[:32].rstrip("-")
        tg = _call(lambda n=tg_name, p=port: elb.create_target_group(
            Name=n, Protocol="TCP", Port=p, VpcId=net.vpc_id, TargetType="alb",
            Tags=label))["TargetGroups"][0]["TargetGroupArn"]
        ctx.on_cleanup(lambda a=tg: _remove_target_group(elb, a))
        _expect_arn(ctx, tg, rf"targetgroup/{re.escape(tg_name)}/[0-9a-f]+", f"port-{port} group")
        groups[port] = tg

    _wait_for(
        lambda: _call(lambda: elb.describe_load_balancers(LoadBalancerArns=[alb_arn]))[
            "LoadBalancers"][0]["State"]["Code"],
        lambda s: s == "active", what="ALB active", budget_s=min(600, (ctx.time_left() or 900.0) - 30))

    def _registered(tg):
        rows = _call(lambda: elb.describe_target_health(TargetGroupArn=tg))["TargetHealthDescriptions"]
        return [r["Target"]["Id"] for r in rows]

    _call(lambda: elb.register_targets(TargetGroupArn=groups[80], Targets=[{"Id": alb_arn}]))
    assert _registered(groups[80]) == [alb_arn], "the ALB is not listed in the port-80 group"

    refused = _refusal(lambda: elb.register_targets(
        TargetGroupArn=groups[8080], Targets=[{"Id": alb_arn}]))
    assert refused == (
        "ValidationError",
        "If the target type is ALB, the target must have at least one listener that matches the "
        "target group port or any specified port overrides",
    ), (
        f"registering the ALB where no listener uses port 8080 answered {refused!r}")
    assert _registered(groups[8080]) == [], "a refused registration still listed the ALB"

    extra = _call(lambda: elb.create_listener(
        LoadBalancerArn=alb_arn, Protocol="HTTP", Port=8080, DefaultActions=answer,
        Tags=label))["Listeners"][0]["ListenerArn"]
    # a listener stays in use while its port's group holds the ALB, so that group goes first
    ctx.on_cleanup(lambda a=extra, g=groups[8080]: (_remove_target_group(elb, g),
                                                    _remove_listener(elb, a)))
    _expect_arn(ctx, extra, listener_shape, "port-8080 listener")

    _call(lambda: elb.register_targets(TargetGroupArn=groups[8080], Targets=[{"Id": alb_arn}]))
    assert _registered(groups[8080]) == [alb_arn], (
        "with a listener on 8080 the same registration should list the ALB")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
